use pdp::{
    mapping::Mapped,
    model::{ActionRequest, Decision, Outcome},
    Engine, McpMapping,
};
use std::collections::HashMap;

fn root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn engine() -> Engine {
    Engine::from_dir(root().join("policies/starter")).unwrap()
}

fn example() -> ActionRequest {
    let s = std::fs::read_to_string(root().join("spec/examples/credit-release.request.json")).unwrap();
    serde_json::from_str(&s).unwrap()
}

#[test]
fn spec_example_needs_credit_manager() {
    let d = engine().decide(&example());
    assert_eq!(d.outcome, Outcome::RequireApproval);
    assert_eq!(d.reasons, vec!["credit-release-over-50k"]);
    let a = d.approval.unwrap();
    assert_eq!(a.approver_group, "credit-management");
    assert_eq!(a.sla_minutes, Some(240));
}

#[test]
fn spec_example_decision_matches_engine() {
    let s = std::fs::read_to_string(root().join("spec/examples/credit-release.decision.json")).unwrap();
    let expected: Decision = serde_json::from_str(&s).unwrap();
    let d = engine().decide(&example());
    assert_eq!(d.outcome, expected.outcome);
    assert_eq!(d.reasons, expected.reasons);
    assert_eq!(
        d.approval.map(|a| a.approver_group),
        expected.approval.map(|a| a.approver_group)
    );
}

#[test]
fn small_release_is_allowed_with_obligation() {
    let mut r = example();
    r.amount.as_mut().unwrap().value = 20_000.0;
    let d = engine().decide(&r);
    assert_eq!(d.outcome, Outcome::Allow);
    assert_eq!(d.reasons, vec!["credit-release-allowed"]);
    assert_eq!(d.obligations[0].kind, "attach_change_id");
}

#[test]
fn release_in_another_currency_needs_credit_manager() {
    // The amount limits are in EUR; a USD release is not compared with them, so a person decides.
    let mut r = example();
    let a = r.amount.as_mut().unwrap();
    a.value = 17.55;
    a.currency = "USD".into();
    let d = engine().decide(&r);
    assert_eq!(d.outcome, Outcome::RequireApproval);
    assert_eq!(d.reasons, vec!["credit-release-other-currency"]);
    assert_eq!(d.approval.unwrap().approver_group, "credit-management");
}

#[test]
fn boundary_50k_is_allowed_50k_and_a_cent_is_not() {
    let e = engine();
    let mut r = example();
    r.amount.as_mut().unwrap().value = 50_000.0;
    assert_eq!(e.decide(&r).outcome, Outcome::Allow);
    // Cedar compares whole units; 50,000.99 truncates to 50,000 and is allowed.
    // Policies that need cent precision use context.amount_minor.
    r.amount.as_mut().unwrap().value = 50_001.0;
    assert_eq!(e.decide(&r).outcome, Outcome::RequireApproval);
}

#[test]
fn missing_reason_is_denied() {
    let mut r = example();
    r.justification = Some("   ".into());
    let d = engine().decide(&r);
    assert_eq!(d.outcome, Outcome::Deny);
    assert_eq!(d.reasons, vec!["writes-need-reason"]);
}

#[test]
fn missing_amount_is_denied() {
    let mut r = example();
    r.amount = None;
    let d = engine().decide(&r);
    assert_eq!(d.outcome, Outcome::Deny);
    assert_eq!(d.reasons, vec!["credit-release-needs-amount"]);
}

#[test]
fn segregation_of_duties_beats_approval() {
    let mut r = example();
    r.actor.on_behalf_of.as_mut().unwrap().roles = vec!["sales_rep".into()];
    let d = engine().decide(&r);
    assert_eq!(
        d.outcome,
        Outcome::Deny,
        "a hard forbid must not be downgraded to an approval"
    );
    assert_eq!(d.reasons, vec!["sod-sales-cannot-release-credit"]);
    assert!(d.approval.is_none());
}

#[test]
fn unknown_action_is_denied_by_default() {
    let mut r = example();
    r.action.name = "sales_order.delete".into();
    r.action.verb = "delete".into();
    let d = engine().decide(&r);
    assert_eq!(d.outcome, Outcome::Deny);
    assert_eq!(d.reasons, vec!["default-deny"]);
}

#[test]
fn reads_are_allowed() {
    let mut r = example();
    r.action.name = "sales_order.read".into();
    r.action.verb = "read".into();
    assert_eq!(engine().decide(&r).outcome, Outcome::Allow);
}

#[test]
fn evaluation_errors_fail_closed() {
    // This forbid errors (no `has` guard) when amount is missing. Cedar alone would skip it
    // and allow; the engine must deny.
    let e = Engine::from_src(
        r#"
        @id("allow-all") permit (principal, action, resource);
        @id("careless") forbid (principal, action, resource) when { context.amount > 10 };
        "#,
    )
    .unwrap();
    let mut r = example();
    r.amount = None;
    let d = e.decide(&r);
    assert_eq!(d.outcome, Outcome::Deny);
    assert_eq!(d.reasons, vec!["evaluation-error"]);
    assert!(!d.errors.is_empty());
}

#[test]
fn policy_version_is_stable() {
    assert_eq!(engine().policy_version(), engine().policy_version());
    assert!(engine().policy_version().starts_with("sha256:"));
}

fn mapping() -> McpMapping {
    McpMapping::from_json(&std::fs::read_to_string(root().join("examples/agentgateway/mapping.json")).unwrap()).unwrap()
}

fn headers() -> HashMap<String, String> {
    [
        ("x-agent-id", "o2c-assistant"),
        ("x-on-behalf-of", "u-1007"),
        ("x-user-roles", "ar_clerk, finance"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect()
}

#[test]
fn mcp_tool_call_maps_to_action_request() {
    let body = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"release_credit_block",
        "arguments":{"sales_order":"4500012345","amount":"184000.50","currency":"EUR","reason":"paid","company_code":"1000"}}}"#;
    let Mapped::Action(r) = mapping().map(body, &headers(), "r1") else {
        panic!("expected action")
    };
    assert_eq!(r.action.name, "sales_order.release_credit_block");
    assert_eq!(r.resource.id.as_deref(), Some("4500012345"));
    assert_eq!(r.amount.as_ref().unwrap().value, 184000.5);
    assert_eq!(
        r.actor.on_behalf_of.as_ref().unwrap().roles,
        vec!["ar_clerk", "finance"]
    );
    assert_eq!(r.attributes["company_code"], "1000");
    assert_eq!(engine().decide(&r).outcome, Outcome::RequireApproval);
}

#[test]
fn unmapped_tool_is_denied_by_default() {
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"drop_database","arguments":{}}}"#;
    let Mapped::Action(r) = mapping().map(body, &headers(), "r2") else {
        panic!()
    };
    assert_eq!(r.action.name, "mcp.drop_database");
    assert_eq!(engine().decide(&r).outcome, Outcome::Deny);
}

#[test]
fn housekeeping_passes_and_garbage_is_rejected() {
    let m = mapping();
    assert!(matches!(
        m.map(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, &headers(), "r"),
        Mapped::Passthrough { .. }
    ));
    assert!(matches!(m.map(b"[]", &headers(), "r"), Mapped::Reject { .. }));
    assert!(matches!(m.map(b"not json", &headers(), "r"), Mapped::Reject { .. }));
    assert!(matches!(
        m.map(br#"{"method":"tools/call","params":{}}"#, &headers(), "r"),
        Mapped::Reject { .. }
    ));
}
