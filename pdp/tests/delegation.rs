//! Agents hiring agents: allow-lists, signed grants, chains, and own vs nested budgets.

use axum::body::Body;
use http_body_util::BodyExt;
use pdp::{
    audit::AuditLog,
    delegation::{Delegation, Mode},
    http,
    model::{ActionRequest, Decision, Outcome},
    totals::Totals,
    Engine, McpMapping,
};
use serde_json::json;
use std::sync::Arc;
use tower::ServiceExt;

/// a may hire b, b may hire c (and x, to test depth); nobody may hire d. The allow-list is on
/// `context.agent.id`, the agent actually acting, so it does not apply up the chain; rules on
/// `principal` do (nested mode).
/// a: 0.05 USDC a day, never payroll. b: 0.10 USDC a day.
const POLICIES: &str = r#"
@id("hire-allow-list")
forbid (principal, action, resource)
when { context.verb == "delegate" }
unless {
  context has resource_id &&
  ((context.agent.id == "a" && context.resource_id == "b") ||
   (context.agent.id == "b" && ["c", "x"].contains(context.resource_id)) ||
   (context.agent.id == "c" && ["a", "x"].contains(context.resource_id)))
};

@id("a-daily-budget")
forbid (principal == Agent::"a", action, resource)
when { context has amount_micro && context has totals &&
       context.totals.day_amount_micro + context.amount_micro > 50000 };

@id("b-daily-budget")
forbid (principal == Agent::"b", action, resource)
when { context has amount_micro && context has totals &&
       context.totals.day_amount_micro + context.amount_micro > 100000 };

@id("a-never-payroll")
forbid (principal == Agent::"a", action == Action::"payroll.run", resource);

@id("allow-rest")
permit (principal, action, resource);
"#;

fn key(n: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[n; 32])
}

fn engine_with(mode: Mode, max_depth: usize) -> Engine {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("pdp-deleg-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("p.cedar"), POLICIES).unwrap();
    Engine::from_dir(&dir)
        .unwrap()
        .with_delegation(Arc::new(Delegation::new(key(7), vec![], mode, max_depth, 3600)))
}

fn engine(mode: Mode) -> Engine {
    engine_with(mode, 3)
}

fn req(id: &str, agent: &str, value: serde_json::Value) -> ActionRequest {
    let mut v = json!({
        "spec_version": "0.1", "request_id": id,
        "actor": { "agent": { "id": agent } },
        "action": { "verb": "execute", "name": "plymove.explain_position" },
        "resource": { "system": "plymove", "type": "tool" },
    });
    v.as_object_mut().unwrap().extend(value.as_object().unwrap().clone());
    serde_json::from_value(v).unwrap()
}

fn spend(id: &str, agent: &str, usdc: f64, token: Option<&str>) -> ActionRequest {
    let mut r = req(id, agent, json!({ "amount": { "value": usdc, "currency": "USDC" } }));
    r.delegation_token = token.map(str::to_owned);
    r
}

fn hire(id: &str, agent: &str, whom: &str, token: Option<&str>) -> ActionRequest {
    let mut r = req(
        id,
        agent,
        json!({ "action": { "verb": "delegate", "name": "agent.delegate" },
                "resource": { "system": "agents", "type": "agent", "id": whom } }),
    );
    r.delegation_token = token.map(str::to_owned);
    r
}

fn token(d: &Decision) -> String {
    d.delegation_grant
        .as_ref()
        .unwrap_or_else(|| panic!("no grant: {d:?}"))
        .token
        .clone()
}

#[test]
fn hiring_follows_the_allow_list() {
    let e = engine(Mode::Nested);
    let d = e.decide(&hire("h1", "a", "b", None));
    assert_eq!(d.outcome, Outcome::Allow);
    let g = d.delegation_grant.unwrap();
    assert_eq!(g.to, "b");
    assert!(g.token.starts_with("d1."));

    let d = e.decide(&hire("h2", "a", "d", None));
    assert_eq!(d.outcome, Outcome::Deny);
    assert_eq!(d.reasons, vec!["hire-allow-list"]);
    assert!(d.delegation_grant.is_none());
}

#[test]
fn nested_a_parents_budget_covers_what_its_delegates_spend() {
    let e = engine(Mode::Nested);
    let b_token = token(&e.decide(&hire("h1", "a", "b", None)));
    assert_eq!(e.decide(&spend("s1", "a", 0.03, None)).outcome, Outcome::Allow);

    let d = e.decide(&spend("s2", "b", 0.015, Some(&b_token)));
    assert_eq!(d.outcome, Outcome::Allow, "{d:?}");
    let by = d.delegated.unwrap();
    assert_eq!((by.origin.as_str(), by.counts_for.clone()), ("a", vec!["a".to_owned()]));

    // a: 0.03 + 0.015 + 0.015 > 0.05, although b is far under its own 0.10.
    let d = e.decide(&spend("s3", "b", 0.015, Some(&b_token)));
    assert_eq!(d.outcome, Outcome::Deny);
    assert_eq!(d.reasons, vec!["a-daily-budget"]);

    // Without the grant, b spends on its own account only.
    assert_eq!(e.decide(&spend("s4", "b", 0.015, None)).outcome, Outcome::Allow);
}

#[test]
fn own_mode_limits_the_delegate_by_its_own_budget_only() {
    let e = engine(Mode::Own);
    let b_token = token(&e.decide(&hire("h1", "a", "b", None)));
    assert_eq!(e.decide(&spend("s1", "a", 0.03, None)).outcome, Outcome::Allow);
    for id in ["s2", "s3", "s4"] {
        let d = e.decide(&spend(id, "b", 0.015, Some(&b_token)));
        assert_eq!(d.outcome, Outcome::Allow, "{id}");
        assert!(d.delegated.unwrap().counts_for.is_empty());
    }
    // ...and its own budget still holds: 0.045 + 0.06 > 0.10.
    assert_eq!(
        e.decide(&spend("s5", "b", 0.06, Some(&b_token))).reasons,
        vec!["b-daily-budget"]
    );
}

#[test]
fn nested_a_delegate_cannot_do_what_its_parent_may_not() {
    let e = engine(Mode::Nested);
    let b_token = token(&e.decide(&hire("h1", "a", "b", None)));
    let payroll = |id: &str, t: Option<&str>| {
        let mut r = req(id, "b", json!({ "action": { "verb": "run", "name": "payroll.run" } }));
        r.delegation_token = t.map(str::to_owned);
        r
    };
    assert_eq!(
        e.decide(&payroll("p1", Some(&b_token))).reasons,
        vec!["a-never-payroll"]
    );
    assert_eq!(e.decide(&payroll("p2", None)).outcome, Outcome::Allow);
    // In own mode the parent's rules do not reach the delegate.
    let own = engine(Mode::Own);
    let t = token(&own.decide(&hire("h1", "a", "b", None)));
    assert_eq!(own.decide(&payroll("p3", Some(&t))).outcome, Outcome::Allow);
}

#[test]
fn chains_count_for_every_ancestor_and_cannot_loop_or_go_too_deep() {
    let e = engine_with(Mode::Nested, 2);
    let b_token = token(&e.decide(&hire("h1", "a", "b", None)));
    let d = e.decide(&hire("h2", "b", "c", Some(&b_token)));
    assert_eq!(d.outcome, Outcome::Allow, "{d:?}");
    let c_token = token(&d);

    // Hires are writes too (a rule can cap hires per hour): 1 for a, then 1 each for b and a.
    assert_eq!(e.totals().len(), 3);
    let d = e.decide(&spend("s1", "c", 0.02, Some(&c_token)));
    assert_eq!(d.outcome, Outcome::Allow);
    let by = d.delegated.unwrap();
    assert_eq!(by.chain, vec!["a", "b"]);
    assert_eq!(by.counts_for, vec!["a", "b"]);
    // The spend: one entry each for c, b and a.
    assert_eq!(e.totals().len(), 6);
    let probe = spend("probe", "a", 0.0, None);
    let a = e.totals().lock(&probe, pdp::totals::now_ms()).context(&probe);
    assert_eq!(a["day_amount_micro"], 20_000);

    // c hiring a would loop; c hiring x would make the chain a, b, c: deeper than 2.
    assert_eq!(
        e.decide(&hire("h3", "c", "a", Some(&c_token))).reasons,
        vec!["delegation-loop"]
    );
    assert_eq!(
        e.decide(&hire("h4", "c", "x", Some(&c_token))).reasons,
        vec!["delegation-too-deep"]
    );

    // A failed action is released for the whole chain.
    e.totals().release("s1");
    assert_eq!(e.totals().len(), 3);
}

#[test]
fn tokens_cannot_be_borrowed_forged_or_used_without_a_key() {
    let e = engine(Mode::Nested);
    let b_token = token(&e.decide(&hire("h1", "a", "b", None)));

    // c presents b's grant.
    let d = e.decide(&spend("t1", "c", 0.01, Some(&b_token)));
    assert_eq!(d.reasons, vec!["invalid-delegation-token"]);
    assert!(d.errors[0].contains("granted to b"), "{:?}", d.errors);

    // Signed with another key.
    let other = Delegation::new(key(8), vec![], Mode::Nested, 3, 3600);
    let forged = other.grant(&hire("f", "a", "b", None), &[], 0).unwrap().token;
    assert_eq!(
        e.decide(&spend("t2", "b", 0.01, Some(&forged))).reasons,
        vec!["invalid-delegation-token"]
    );

    // Tampered payload, same signature.
    let mut parts: Vec<&str> = b_token.split('.').collect();
    let altered = parts[1].replace('A', "B");
    parts[1] = &altered;
    assert_eq!(
        e.decide(&spend("t3", "b", 0.01, Some(&parts.join(".")))).reasons,
        vec!["invalid-delegation-token"]
    );

    // Expired: granted with an expiry in the past.
    let ours = Delegation::new(key(7), vec![], Mode::Nested, 3, 3600);
    let old = ours.grant(&hire("o", "a", "b", None), &[], 1_000).unwrap().token;
    let d = e.decide(&spend("t4", "b", 0.01, Some(&old)));
    assert!(d.errors[0].contains("expired"), "{:?}", d.errors);

    // An engine without a delegation key refuses tokens instead of ignoring them.
    let plain = Engine::from_src(POLICIES).unwrap();
    assert_eq!(
        plain.decide(&spend("t5", "b", 0.01, Some(&b_token))).reasons,
        vec!["delegation-not-configured"]
    );
    // A rotated-out key that is still listed is accepted.
    let rotated = Engine::from_src(POLICIES)
        .unwrap()
        .with_delegation(Arc::new(Delegation::new(
            key(9),
            vec![key(7).verifying_key()],
            Mode::Nested,
            3,
            3600,
        )));
    assert_eq!(
        rotated.decide(&spend("t6", "b", 0.01, Some(&b_token))).outcome,
        Outcome::Allow
    );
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
async fn audit_records_the_chain_and_a_restart_restores_every_ancestors_totals() {
    let path = std::env::temp_dir().join(format!("pdp-deleg-audit-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let engine = Arc::new(engine(Mode::Nested));
    let app = http::router(http::AppState {
        engine: engine.clone(),
        mapping: Arc::new(McpMapping::from_json(r#"{"system":"default"}"#).unwrap()),
        audit: Some(Arc::new(AuditLog::open(&path, None).unwrap())),
        extra_health: None,
        identity: None,
        redeemer: None,
        mode: Default::default(),
    });
    let v = post(
        &app,
        "/v0/decide",
        serde_json::to_string(&hire("h1", "a", "b", None)).unwrap(),
    )
    .await;
    let b_token = v["delegation_grant"]["token"].as_str().unwrap().to_owned();
    for id in ["s1", "s2"] {
        let v = post(
            &app,
            "/v0/decide",
            serde_json::to_string(&spend(id, "b", 0.02, Some(&b_token))).unwrap(),
        )
        .await;
        assert_eq!(v["outcome"], "allow", "{v}");
        assert_eq!(v["delegated"]["origin"], "a");
    }

    let fresh = Totals::new(100);
    fresh.restore_from_audit(&path, pdp::totals::now_ms()).unwrap();
    let probe = spend("probe", "a", 0.0, None);
    assert_eq!(
        fresh.lock(&probe, pdp::totals::now_ms()).context(&probe)["day_amount_micro"],
        40_000,
        "a's totals include what b spent for it"
    );
    // The record names who the action was done for.
    let log = std::fs::read_to_string(&path).unwrap();
    assert!(log.contains("\"counts_for\":[\"a\"]"), "{log}");
}

#[test]
fn parallel_chains_neither_deadlock_nor_overshoot_the_parents_budget() {
    let e = Arc::new(engine(Mode::Nested));
    let b_token = token(&e.decide(&hire("h1", "a", "b", None)));
    // a's budget: 50,000 millionths. 8 threads, half as a, half as b for a, 0.001 each.
    let allowed = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for t in 0..8 {
            let (e, b_token, allowed) = (e.clone(), b_token.clone(), &allowed);
            s.spawn(move || {
                for i in 0..20 {
                    let id = format!("p{t}-{i}");
                    let r = if t % 2 == 0 {
                        spend(&id, "a", 0.001, None)
                    } else {
                        spend(&id, "b", 0.001, Some(&b_token))
                    };
                    if e.decide(&r).outcome == Outcome::Allow {
                        allowed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            });
        }
    });
    assert_eq!(allowed.into_inner(), 50, "exactly a's budget, whoever spent it");
}
