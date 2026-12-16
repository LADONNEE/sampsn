//! Amounts finer than a cent (USDC has six decimals): `amount_micro`, micro totals, fingerprints.

use pdp::{
    approval::fingerprint,
    engine::cedar_context,
    model::{ActionRequest, Outcome},
    totals::Totals,
    Engine,
};
use sha2::{Digest, Sha256};

fn root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn call(id: &str, value: f64) -> ActionRequest {
    serde_json::from_value(serde_json::json!({
        "spec_version": "0.1",
        "request_id": id,
        "actor": { "agent": { "id": "demo-agent@v1" } },
        "action": { "verb": "execute", "name": "plymove.explain_position" },
        "resource": { "system": "plymove", "type": "tool", "id": "explain_position" },
        "amount": { "value": value, "currency": "USDC" }
    }))
    .unwrap()
}

/// At most 0.02 USDC a call and 0.05 USDC a day, written in millionths.
fn usdc_engine() -> Engine {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("pdp-usdc-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("usdc.cedar"),
        r#"
@id("usdc-per-call-max")
forbid (principal, action, resource)
when { context has amount_micro && context has currency && context.currency == "USDC" &&
       context.amount_micro > 20000 };

@id("usdc-daily-budget")
forbid (principal, action, resource)
when { context has amount_micro && context has currency && context.currency == "USDC" &&
       context has totals && context.totals.day_amount_micro + context.amount_micro > 50000 };

@id("allow-rest")
permit (principal, action, resource);
"#,
    )
    .unwrap();
    Engine::from_dir(&dir).unwrap()
}

#[test]
fn context_carries_millionths() {
    let c = cedar_context(&call("c1", 0.015), None);
    assert_eq!(c["amount_micro"], 15_000);
    assert_eq!(c["amount_minor"], 2, "cents round 0.015 up: why micro exists");
    assert_eq!(c["amount"], 0);
    assert_eq!(c["currency"], "USDC");
}

#[test]
fn per_call_limit_sees_fractions_of_a_cent() {
    let e = usdc_engine();
    assert_eq!(e.decide(&call("a", 0.015)).outcome, Outcome::Allow);
    assert_eq!(e.decide(&call("b", 0.02)).outcome, Outcome::Allow);
    // 0.024 is 2 cents after rounding, but more than 0.02.
    let d = e.decide(&call("c", 0.024));
    assert_eq!(d.outcome, Outcome::Deny);
    assert!(d.reasons.contains(&"usdc-per-call-max".to_owned()), "{:?}", d.reasons);
}

#[test]
fn daily_budget_adds_up_in_millionths() {
    let e = usdc_engine();
    // 3 x 0.015 = 0.045; in cents that would be 3 x 2 = 6 and the 3rd would already be over 5.
    for id in ["d1", "d2", "d3"] {
        assert_eq!(e.decide(&call(id, 0.015)).outcome, Outcome::Allow, "{id}");
    }
    let d = e.decide(&call("d4", 0.015));
    assert_eq!(d.outcome, Outcome::Deny);
    assert_eq!(d.reasons, vec!["usdc-daily-budget"]);
    // 0.005 still fits exactly: 0.045 + 0.005 = 0.05.
    assert_eq!(e.decide(&call("d5", 0.005)).outcome, Outcome::Allow);
}

#[test]
fn totals_report_micro_sums() {
    let t = Totals::new(100);
    let now = 1_800_000_000_000u64;
    for id in ["t1", "t2"] {
        let r = call(id, 0.015);
        t.lock(&r, now).reserve(&r).unwrap();
    }
    let probe = call("t3", 0.001);
    let c = t.lock(&probe, now + 1000).context(&probe);
    assert_eq!(c["day_amount_micro"], 30_000);
    assert_eq!(c["hour_amount_micro"], 30_000);
    assert_eq!(
        c["day_amount_minor"], 4,
        "cents keep their old meaning: sum of rounded amounts"
    );
    assert_eq!(c["day_amount"], 0);
}

#[test]
fn huge_amounts_saturate_instead_of_wrapping() {
    let t = Totals::new(100);
    let now = 1_800_000_000_000u64;
    for id in ["h1", "h2"] {
        let r = call(id, 1e300);
        t.lock(&r, now).reserve(&r).unwrap();
    }
    let probe = call("h3", 1.0);
    let c = t.lock(&probe, now).context(&probe);
    assert_eq!(c["day_amount_micro"], i64::MAX);
    // And the engine denies rather than allows: the sum overflows in Cedar, an evaluation error.
    let e = usdc_engine();
    assert_eq!(e.decide(&call("h4", 1e300)).outcome, Outcome::Deny);
}

#[test]
fn fingerprint_tells_fractions_of_a_cent_apart() {
    assert_ne!(fingerprint(&call("f", 0.015)), fingerprint(&call("f", 0.02)));
    assert_ne!(fingerprint(&call("f", 0.02)), fingerprint(&call("f", 0.024)));
    assert_eq!(
        fingerprint(&call("f", 0.015)),
        fingerprint(&call("g", 0.015)),
        "request id is not bound"
    );
}

#[test]
fn whole_cent_fingerprints_are_unchanged() {
    // The format before micro amounts existed, so approvals pending across the upgrade stay valid.
    let r: ActionRequest = serde_json::from_str(
        &std::fs::read_to_string(root().join("spec/examples/credit-release.request.json")).unwrap(),
    )
    .unwrap();
    let canonical = [
        "o2c-assistant@v3",
        "u-1007",
        "sales_order.release_credit_block",
        "sap-s4-prod",
        "sales_order",
        "4500012345",
        "18400000EUR",
        &serde_json::to_string(&r.attributes).unwrap(),
    ]
    .join("\u{1f}");
    let old: String = Sha256::digest(canonical.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(fingerprint(&r), old);
}
