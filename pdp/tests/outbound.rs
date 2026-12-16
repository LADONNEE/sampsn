//! Outbound messages: recipients from MCP tool calls (examples/outbound/) and the starter pack
//! (policies/starter/outbound.cedar, own domain example.com, own channel C0000000000).

use pdp::{
    engine::cedar_context,
    mapping::{domain_of, split_addresses, Mapped, McpMapping},
    model::{ActionRequest, Outcome},
    Engine,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;

fn root() -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn starter() -> Engine {
    Engine::from_dir(root().join("policies/starter")).unwrap()
}

fn mapping(name: &str) -> McpMapping {
    McpMapping::from_json(&std::fs::read_to_string(root().join("examples/outbound").join(name)).unwrap()).unwrap()
}

fn call(m: &McpMapping, id: &str, agent: &str, tool: &str, args: Value) -> ActionRequest {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": tool, "arguments": args}});
    let headers = HashMap::from([("x-agent-id".to_owned(), agent.to_owned())]);
    match m.map(body.to_string().as_bytes(), &headers, id) {
        Mapped::Action(r) => *r,
        other => panic!("not an action: {other:?}"),
    }
}

fn email(id: &str, agent: &str, to: Value) -> ActionRequest {
    call(
        &mapping("gmail.json"),
        id,
        agent,
        "send_email",
        json!({"to": to, "subject": "Invoice 1042", "body": "Attached."}),
    )
}

fn reasons(e: &Engine, r: &ActionRequest) -> (Outcome, Vec<String>) {
    let d = e.decide(r);
    (d.outcome, d.reasons)
}

#[test]
fn addresses_are_split_like_a_mail_client_does() {
    assert_eq!(
        split_addresses(r#"A@X.com, "Doe, John" <j@y.com>; Bob <b@z.com>,, mailto:c@w.org"#),
        vec!["a@x.com", "j@y.com", "b@z.com", "c@w.org"]
    );
    assert_eq!(domain_of("a@acme.com."), "acme.com");
    assert_eq!(domain_of("a@b@evil.com"), "evil.com");
    for bad in ["no-at-sign", "@acme.com", "a@", "a@ac me.com"] {
        assert_eq!(domain_of(bad), "", "{bad}");
    }
}

#[test]
fn mapping_counts_unique_recipients_as_the_amount() {
    let r = call(
        &mapping("gmail.json"),
        "m1",
        "mailer",
        "send_email",
        json!({
            "to": ["Ann <ann@Example.com>", "bob@example.com"],
            "cc": "ann@example.com, carl@partner.io",
            "bcc": [{"email": "dora@example.com"}],
            "subject": "Q3 figures",
            "attachments": ["/tmp/q3.pdf"]
        }),
    );
    assert_eq!(r.action.name, "email.send");
    assert_eq!(r.justification.as_deref(), Some("Q3 figures"));
    assert_eq!(r.attributes["recipient_count"], 4);
    assert_eq!(
        r.attributes["recipients"],
        json!([
            "ann@example.com",
            "bob@example.com",
            "carl@partner.io",
            "dora@example.com"
        ])
    );
    assert_eq!(r.attributes["recipient_domains"], json!(["example.com", "partner.io"]));
    let a = r.amount.as_ref().unwrap();
    assert_eq!((a.value, a.currency.as_str()), (4.0, "RECIPIENTS"));

    // Lists of strings reach Cedar as sets; other lists are still dropped.
    let c = cedar_context(&r, None);
    assert_eq!(c["attributes"]["attachments"], json!(["/tmp/q3.pdf"]));
    assert_eq!(
        c["attributes"]["recipient_domains"],
        json!(["example.com", "partner.io"])
    );
}

#[test]
fn internal_mail_goes_external_waits_for_comms() {
    let e = starter();
    assert_eq!(
        reasons(&e, &email("e1", "mailer", json!(["a@example.com", "b@example.com"]))).0,
        Outcome::Allow
    );

    let (o, r) = reasons(&e, &email("e2", "mailer", json!(["a@example.com", "x@gmail.com"])));
    assert_eq!(o, Outcome::RequireApproval);
    assert_eq!(r, vec!["email-external-needs-comms"]);

    // A look-alike domain or a subdomain is not the company's domain.
    for to in ["x@example.com.evil.io", "x@mail.example.com", "x@examp1e.com"] {
        assert_eq!(
            reasons(&e, &email(&format!("e-{to}"), "mailer", json!([to]))).0,
            Outcome::RequireApproval,
            "{to}"
        );
    }
    // A draft leaves nothing: allowed even to outsiders.
    let d = call(
        &mapping("gmail.json"),
        "e3",
        "mailer",
        "draft_email",
        json!({"to": ["x@gmail.com"], "subject": "Draft"}),
    );
    assert_eq!(reasons(&e, &d).0, Outcome::Allow);
}

#[test]
fn approval_covers_exactly_these_recipients() {
    let e = starter();
    let one = e.decide(&email("p1", "mailer", json!(["x@gmail.com"])));
    let two = e.decide(&email("p2", "mailer", json!(["x@gmail.com", "y@gmail.com"])));
    let fp = |d: &pdp::model::Decision| d.approval.as_ref().map(|a| a.fingerprint.clone()).unwrap();
    assert_ne!(fp(&one), fp(&two), "adding a recipient needs a new approval");
}

#[test]
fn unreadable_or_missing_recipients_are_refused() {
    let e = starter();
    for (to, id) in [
        (json!(["not-an-address"]), "u1"),
        (json!([]), "u2"),
        (json!(["a@example.com", "@example.com"]), "u3"),
        (json!([{"name": "Ann"}]), "u4"),
    ] {
        let (o, r) = reasons(&e, &email(id, "mailer", to.clone()));
        assert_eq!(o, Outcome::Deny, "{to}");
        assert!(r.contains(&"email-recipients-unreadable".to_owned()), "{to}: {r:?}");
    }
    // No `to` at all.
    let r = call(
        &mapping("gmail.json"),
        "u5",
        "mailer",
        "send_email",
        json!({"subject": "x"}),
    );
    assert_eq!(reasons(&e, &r).0, Outcome::Deny);
}

fn internal(n: usize) -> Value {
    json!((0..n).map(|i| format!("p{i}@example.com")).collect::<Vec<_>>())
}

#[test]
fn big_sends_need_comms_and_mass_mailings_are_refused() {
    let e = starter();
    assert_eq!(reasons(&e, &email("b1", "a1", internal(50))).0, Outcome::Allow);
    let (o, r) = reasons(&e, &email("b2", "a2", internal(51)));
    assert_eq!(
        (o, r),
        (
            Outcome::RequireApproval,
            vec!["email-over-50-recipients-needs-comms".to_owned()]
        )
    );
    let (o, r) = reasons(&e, &email("b3", "a3", internal(501)));
    assert_eq!(o, Outcome::Deny);
    assert!(r.contains(&"email-over-500-recipients".to_owned()), "{r:?}");
}

#[test]
fn recipients_per_hour_are_capped_per_agent() {
    let e = starter();
    for i in 0..4 {
        assert_eq!(
            reasons(&e, &email(&format!("h{i}"), "newsletter@v2", internal(50))).0,
            Outcome::Allow
        );
    }
    // 200 so far: one more recipient is over the hour's cap, approval or not.
    let (o, r) = reasons(&e, &email("h4", "newsletter@v3", internal(1)));
    assert_eq!((o, r), (Outcome::Deny, vec!["email-recipients-per-hour".to_owned()]));
    // Another agent has its own hour.
    assert_eq!(reasons(&e, &email("h5", "support-bot", internal(1))).0, Outcome::Allow);
}

#[test]
fn chat_posts_outside_listed_channels_need_comms() {
    let e = starter();
    let m = mapping("slack.json");
    let post = |id: &str, tool: &str, args: Value| call(&m, id, "helper", tool, args);
    assert_eq!(
        reasons(
            &e,
            &post(
                "c1",
                "slack_post_message",
                json!({"channel_id": "C0000000000", "text": "Build is green"})
            )
        )
        .0,
        Outcome::Allow
    );
    let (o, r) = reasons(
        &e,
        &post(
            "c2",
            "slack_post_message",
            json!({"channel_id": "C0GENERAL01", "text": "Hello all"}),
        ),
    );
    assert_eq!(
        (o, r),
        (Outcome::RequireApproval, vec!["chat-channel-needs-comms".to_owned()])
    );
    // The korotovsky server's tool and thread replies are the same action.
    let r = post(
        "c3",
        "conversations_add_message",
        json!({"channel_id": "@ann_dm", "payload": "hi"}),
    );
    assert_eq!(
        (r.action.name.as_str(), r.justification.as_deref()),
        ("chat.post", Some("hi"))
    );
    assert_eq!(reasons(&e, &r).0, Outcome::RequireApproval);
    let r = post(
        "c4",
        "slack_reply_to_thread",
        json!({"channel_id": "C0000000000", "thread_ts": "1.2", "text": "done"}),
    );
    assert_eq!(reasons(&e, &r).0, Outcome::Allow);
    // A post without text has no reason an auditor can read.
    let r = post("c5", "slack_post_message", json!({"channel_id": "C0000000000"}));
    assert_eq!(reasons(&e, &r), (Outcome::Deny, vec!["writes-need-reason".to_owned()]));
}

#[test]
fn chat_posts_per_hour_are_capped() {
    let e = starter();
    let m = mapping("slack.json");
    for i in 0..60 {
        let r = call(
            &m,
            &format!("r{i}"),
            "chatty",
            "slack_post_message",
            json!({"channel_id": "C0000000000", "text": "tick"}),
        );
        assert_eq!(reasons(&e, &r).0, Outcome::Allow, "post {i}");
    }
    let r = call(
        &m,
        "r60",
        "chatty",
        "slack_post_message",
        json!({"channel_id": "C0000000000", "text": "tick"}),
    );
    assert_eq!(reasons(&e, &r), (Outcome::Deny, vec!["chat-posts-per-hour".to_owned()]));
}

#[test]
fn bad_recipient_mappings_are_refused_at_start() {
    let bad = [
        r#"{"system":"m","tools":{"s":{"action":"email.send","resource_type":"email","amount":"/n","recipients":{"fields":["/to"],"as_amount":true}}}}"#,
        r#"{"system":"m","tools":{"s":{"action":"email.send","resource_type":"email","recipients":{"fields":[]}}}}"#,
        r#"{"system":"m","tools":{"s":{"action":"email.send","resource_type":"email","recipients":{"fields":["to"]}}}}"#,
        r#"{"system":"m","tools":{"s":{"action":"email.send","resource_type":"email","recipients":{"fields":["/to"]},"attributes":{"recipient_count":"/n"}}}}"#,
        r#"{"system":"m","tools":{"s":{"action":"email.send","resource_type":"email","recipients":{"fields":["/to"],"as_amount":true,"x":1}}}}"#,
    ];
    for b in bad {
        assert!(McpMapping::from_json(b).is_err(), "{b}");
    }
}

#[test]
fn rules_can_test_attachments_as_a_set() {
    let dir = std::env::temp_dir().join(format!("pdp-outbound-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("a.cedar"),
        r#"
@id("no-attachments-outside")
forbid (principal, action == Action::"email.send", resource)
when { context.attributes has attachments && !context.attributes.attachments.isEmpty() &&
       !["example.com"].containsAll(context.attributes.recipient_domains) };
@id("allow") permit (principal, action, resource);
"#,
    )
    .unwrap();
    let e = Engine::from_dir(&dir).unwrap();
    let m = mapping("gmail.json");
    let send = |id: &str, to: &str, att: Value| {
        call(
            &m,
            id,
            "mailer",
            "send_email",
            json!({"to": [to], "subject": "s", "attachments": att}),
        )
    };
    assert_eq!(
        reasons(&e, &send("a1", "x@gmail.com", json!(["/f.pdf"]))).0,
        Outcome::Deny
    );
    assert_eq!(reasons(&e, &send("a2", "x@gmail.com", json!([]))).0, Outcome::Allow);
    assert_eq!(
        reasons(&e, &send("a3", "x@example.com", json!(["/f.pdf"]))).0,
        Outcome::Allow
    );
}
