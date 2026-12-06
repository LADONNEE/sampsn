//! Per-agent running totals.

use axum::body::Body;
use http_body_util::BodyExt;
use pdp::{
    audit::AuditLog,
    http,
    model::{ActionRequest, Outcome},
    totals::Totals,
    Engine, McpMapping,
};
use std::{path::PathBuf, sync::Arc};
use tower::ServiceExt;

fn root() -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn starter() -> Engine {
    Engine::from_dir(root().join("policies/starter")).unwrap()
}

fn release(id: &str, agent: &str, amount: f64, currency: &str) -> ActionRequest {
    let mut r: ActionRequest = serde_json::from_str(
        &std::fs::read_to_string(root().join("spec/examples/credit-release.request.json")).unwrap(),
    )
    .unwrap();
    r.request_id = id.into();
    r.actor.agent.id = agent.into();
    r.amount.as_mut().unwrap().value = amount;
    r.amount.as_mut().unwrap().currency = currency.into();
    r
}

#[test]
fn daily_cap_per_agent_needs_approval() {
    let e = starter();
    // 11 x 45,000 = 495,000: under the per-release limit and under the daily cap.
    for i in 0..11 {
        let d = e.decide(&release(&format!("r{i}"), "o2c-assistant@v3", 45_000.0, "EUR"));
        assert_eq!(d.outcome, Outcome::Allow, "{i}: {:?}", d.reasons);
    }
    // The 12th would reach 540,000.
    let d = e.decide(&release("r11", "o2c-assistant@v4", 45_000.0, "EUR"));
    assert_eq!(d.outcome, Outcome::RequireApproval);
    assert_eq!(d.reasons, vec!["credit-release-daily-limit"]);
    // A small one still fits; another agent has its own totals; another currency does not add up.
    assert_eq!(
        e.decide(&release("r12", "o2c-assistant", 4_000.0, "EUR")).outcome,
        Outcome::Allow
    );
    assert_eq!(
        e.decide(&release("r13", "ar-bot", 45_000.0, "EUR")).outcome,
        Outcome::Allow
    );
    assert_eq!(e.totals().len(), 13);
    // A released reservation frees room again.
    e.totals().release("r0");
    assert_eq!(
        e.decide(&release("r14", "o2c-assistant", 41_000.0, "EUR")).outcome,
        Outcome::Allow
    );
}

#[test]
fn reads_are_not_counted_and_denials_not_reserved() {
    let e = starter();
    let mut read = release("q1", "o2c-assistant", 1.0, "EUR");
    read.action.verb = "read".into();
    e.decide(&read);
    let mut no_reason = release("q2", "o2c-assistant", 1.0, "EUR");
    no_reason.justification = None;
    assert_ne!(e.decide(&no_reason).outcome, Outcome::Allow);
    assert_eq!(e.totals().len(), 0);
}

#[test]
fn windows_roll() {
    let t = Totals::new(100);
    let r = release("w1", "a", 100.0, "EUR");
    let t0 = 1_800_000_000_000u64;
    t.lock(&r, t0).reserve(&r).unwrap();
    let r2 = release("w2", "a", 50.5, "EUR");
    let ctx = |at: u64| t.lock(&r2, at).context(&r2);
    let c = ctx(t0 + 1000);
    assert_eq!(
        (c["hour_count"].as_i64(), c["day_amount_minor"].as_i64()),
        (Some(1), Some(10_000))
    );
    let c = ctx(t0 + 2 * 3_600_000);
    assert_eq!(
        (
            c["hour_count"].as_i64(),
            c["day_count"].as_i64(),
            c["day_amount"].as_i64()
        ),
        (Some(0), Some(1), Some(100))
    );
    let c = ctx(t0 + 25 * 3_600_000);
    assert_eq!(c["day_count"].as_i64(), Some(0));
    assert!(t.is_empty());
    // Other currency: counted, but no amount.
    let usd = release("w3", "a", 10.0, "USD");
    t.lock(&usd, t0).reserve(&usd).unwrap();
    let c = t.lock(&r2, t0).context(&r2);
    assert_eq!((c["day_count"].as_i64(), c["day_amount"].as_i64()), (Some(1), Some(0)));
}

#[test]
fn store_full_fails_closed() {
    let e = starter().with_totals(Arc::new(Totals::new(1)));
    assert_eq!(e.decide(&release("f1", "a", 10.0, "EUR")).outcome, Outcome::Allow);
    let d = e.decide(&release("f2", "a", 10.0, "EUR"));
    assert_eq!(
        (d.outcome, d.reasons[0].as_str()),
        (Outcome::Deny, "running-totals-full")
    );
}

#[test]
fn concurrent_calls_cannot_both_slip_under_the_cap() {
    let e = Arc::new(starter());
    // 450,000 already used: only one more 45,000 release fits.
    for i in 0..10 {
        e.decide(&release(&format!("c{i}"), "o2c-assistant", 45_000.0, "EUR"));
    }
    let handles: Vec<_> = (0..16)
        .map(|i| {
            let e = e.clone();
            std::thread::spawn(move || {
                e.decide(&release(&format!("p{i}"), "o2c-assistant", 45_000.0, "EUR"))
                    .outcome
            })
        })
        .collect();
    let allowed = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|o| *o == Outcome::Allow)
        .count();
    assert_eq!(allowed, 1);
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("af-totals-{}-{name}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

async fn post(app: &axum::Router, path: &str, body: String) -> serde_json::Value {
    let res = app
        .clone()
        .oneshot(
            axum::http::Request::post(path)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

#[tokio::test]
async fn failed_outcome_releases_and_restart_restores() {
    let path = tmp("audit.jsonl");
    let engine = Arc::new(starter());
    let app = http::router(http::AppState {
        engine: engine.clone(),
        mapping: Arc::new(McpMapping::from_json(r#"{"system":"default"}"#).unwrap()),
        audit: Some(Arc::new(AuditLog::open(&path, None).unwrap())),
        extra_health: None,
        identity: None,
        redeemer: None,
        mode: Default::default(),
    });
    for id in ["h1", "h2", "h3"] {
        let v = post(
            &app,
            "/v0/decide",
            serde_json::to_string(&release(id, "o2c-assistant", 30_000.0, "EUR")).unwrap(),
        )
        .await;
        assert_eq!(v["outcome"], "allow");
    }
    assert_eq!(engine.totals().len(), 3);
    let v = post(
        &app,
        "/v0/audit/outcome",
        r#"{"request_id":"h2","status":"failed","detail":"S/4 locked"}"#.into(),
    )
    .await;
    assert_eq!(v["recorded"], true);
    assert_eq!(engine.totals().len(), 2);

    // A new process rebuilds the same totals from the audit log.
    let fresh = Totals::new(100);
    fresh.restore_from_audit(&path, pdp::totals::now_ms()).unwrap();
    assert_eq!(fresh.len(), 2);
    let probe = release("h9", "o2c-assistant", 1.0, "EUR");
    assert_eq!(
        fresh.lock(&probe, pdp::totals::now_ms()).context(&probe)["day_amount"],
        60_000
    );
    // Records older than 24 hours are skipped.
    let later = Totals::new(100);
    later
        .restore_from_audit(&path, pdp::totals::now_ms() + 25 * 3_600_000)
        .unwrap();
    assert!(later.is_empty());
}
