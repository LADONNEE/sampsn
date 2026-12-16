//! Cloud spend: aws and gcloud commands in MCP tool calls (examples/cloud/, pdp/src/cli.rs) and
//! the starter pack (policies/starter/cloud.cedar: regions us-east-1, eu-west-1, us-central1,
//! europe-west1; approval above 5 USD an hour; refused above 50; 20 USD an hour a day).

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use pdp::{
    approval::{fingerprint, ApprovalVerifier},
    cli::split_words,
    mapping::{Mapped, McpMapping},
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

fn example(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(root().join("examples/cloud").join(name)).unwrap()).unwrap()
}

fn mapping(v: &Value) -> McpMapping {
    McpMapping::from_json(&v.to_string()).unwrap()
}

fn aws() -> McpMapping {
    mapping(&example("aws.json"))
}

/// The gcloud example with prices filled in, as a user would (test values, not list prices).
fn gcloud_priced() -> McpMapping {
    let mut v = example("gcloud.json");
    v["tools"]["run_gcloud_command"]["command"]["prices_per_hour"] =
        json!({"e2-medium": 0.04, "n2-standard-4": 0.2, "a2-highgpu-1g": 4.0});
    mapping(&v)
}

fn call_as(m: &McpMapping, id: &str, agent: &str, tool: &str, args: Value) -> ActionRequest {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": tool, "arguments": args}});
    let headers = HashMap::from([("x-agent-id".to_owned(), agent.to_owned())]);
    match m.map(body.to_string().as_bytes(), &headers, id) {
        Mapped::Action(r) => *r,
        other => panic!("not an action: {other:?}"),
    }
}

fn aws_cmd(id: &str, agent: &str, cmd: Value) -> ActionRequest {
    call_as(&aws(), id, agent, "call_aws", json!({"cli_command": cmd}))
}

fn gcloud(m: &McpMapping, id: &str, agent: &str, args: &[&str]) -> ActionRequest {
    call_as(m, id, agent, "run_gcloud_command", json!({"args": args}))
}

fn decide(e: &Engine, r: &ActionRequest) -> (Outcome, Vec<String>) {
    let d = e.decide(r);
    (d.outcome, d.reasons)
}

fn one(o: Outcome, rule: &str) -> (Outcome, Vec<String>) {
    (o, vec![rule.to_owned()])
}

fn per_hour(r: &ActionRequest) -> Option<f64> {
    r.amount.as_ref().map(|a| {
        assert_eq!(a.currency, "USD_PER_HOUR");
        (a.value * 1e6).round() / 1e6
    })
}

fn attr<'a>(r: &'a ActionRequest, k: &str) -> &'a Value {
    r.attributes.get(k).unwrap_or(&Value::Null)
}

const LAUNCH: &str = "aws ec2 run-instances --image-id ami-0abc --region us-east-1";

#[test]
fn words_are_split_like_a_shell_does() {
    assert_eq!(
        split_words(r#"aws ec2 create-tags --tags 'Key=Name,Value=web 1' "Key=env,Value=\"prod\"" a\ b"#).unwrap(),
        vec![
            "aws",
            "ec2",
            "create-tags",
            "--tags",
            "Key=Name,Value=web 1",
            "Key=env,Value=\"prod\"",
            "a b"
        ]
    );
    assert_eq!(split_words("aws s3 ls 'unclosed"), None);
}

#[test]
fn an_aws_launch_is_priced_from_its_size_and_count() {
    let e = starter();
    let r = aws_cmd(
        "a1",
        "ops",
        json!(format!("{LAUNCH} --instance-type t3.micro --count 2")),
    );
    assert_eq!(attr(&r, "command"), &json!("ec2 run-instances"));
    assert_eq!(attr(&r, "operation"), &json!("run-instances"));
    assert_eq!((attr(&r, "size"), attr(&r, "count")), (&json!("t3.micro"), &json!(2)));
    assert_eq!(attr(&r, "region"), &json!("us-east-1"));
    assert_eq!(per_hour(&r), Some(0.0208));
    assert_eq!(
        r.justification.as_deref(),
        Some(format!("{LAUNCH} --instance-type t3.micro --count 2").as_str())
    );
    assert_eq!(decide(&e, &r).0, Outcome::Allow);

    // Global options before the service, --flag=value, a range of counts (the most counts).
    let r = aws_cmd(
        "a2",
        "ops",
        json!(
            "aws --debug --region=eu-west-1 ec2 run-instances --image-id ami-1 --instance-type=m7i.large --count 1:3"
        ),
    );
    assert_eq!(
        (attr(&r, "command"), attr(&r, "region")),
        (&json!("ec2 run-instances"), &json!("eu-west-1"))
    );
    assert_eq!(per_hour(&r), Some(0.3024));
    // A list holding one command is one command.
    let r = aws_cmd("a3", "ops", json!([format!("{LAUNCH} --instance-type t3.medium")]));
    assert_eq!(per_hour(&r), Some(0.0416));
}

#[test]
fn a_cost_in_doubt_is_unknown_not_low() {
    let e = starter();
    for (why, extra) in [
        (
            "abbreviated --count (the AWS CLI accepts it)",
            "--instance-type t3.micro --cou 100",
        ),
        ("abbreviated --instance-type", "--instance-t p5.48xlarge"),
        ("count given twice", "--instance-type t3.micro --count 1 --count 100"),
        (
            "size given twice",
            "--instance-type t3.micro --instance-type p5.48xlarge",
        ),
        (
            "parameters from a file",
            "--instance-type t3.micro --cli-input-json file://launch.json",
        ),
        ("launch template, no size", "--launch-template LaunchTemplateName=gpu"),
        ("size without a price", "--instance-type x2iedn.32xlarge"),
        ("count is not a number", "--instance-type t3.micro --count many"),
        ("size flag without a value", "--instance-type --count 1"),
    ] {
        let r = aws_cmd("d", "ops", json!(format!("{LAUNCH} {extra}")));
        assert_eq!(attr(&r, "cost_known"), &json!(false), "{why}");
        assert_eq!(per_hour(&r), None, "{why}");
        assert_eq!(
            decide(&e, &r),
            one(Outcome::RequireApproval, "cloud-cost-unknown-needs-platform"),
            "{why}"
        );
    }
}

#[test]
fn big_launches_need_platform_and_huge_ones_are_refused() {
    let e = starter();
    let r = aws_cmd(
        "b1",
        "trainer",
        json!(format!("{LAUNCH} --instance-type g5.xlarge --count 6")),
    );
    assert_eq!(per_hour(&r), Some(6.036));
    assert_eq!(
        decide(&e, &r),
        one(Outcome::RequireApproval, "cloud-over-5-per-hour-needs-platform")
    );
    let r = aws_cmd("b2", "trainer", json!(format!("{LAUNCH} --instance-type p5.48xlarge")));
    let (o, why) = decide(&e, &r);
    assert_eq!(o, Outcome::Deny);
    assert!(why.contains(&"cloud-over-50-per-hour".to_owned()), "{why:?}");
    // Resizing to a size counts like starting one.
    let r = aws_cmd(
        "b3",
        "trainer",
        json!("aws ec2 modify-instance-attribute --instance-id i-1 --instance-type p5.48xlarge --region us-east-1"),
    );
    assert_eq!(decide(&e, &r).0, Outcome::Deny);
}

#[test]
fn capacity_started_per_day_is_capped_per_agent() {
    let e = starter();
    // 9 x 2.016 = 18.144 an hour started today.
    for i in 0..9 {
        let r = aws_cmd(
            &format!("c{i}"),
            "scaler@v1",
            json!(format!("{LAUNCH} --instance-type m7i.xlarge --count 10")),
        );
        assert_eq!(decide(&e, &r).0, Outcome::Allow, "launch {i}");
    }
    let r = aws_cmd(
        "c9",
        "scaler@v2",
        json!(format!("{LAUNCH} --instance-type m7i.xlarge --count 10")),
    );
    assert_eq!(
        decide(&e, &r),
        one(Outcome::RequireApproval, "cloud-daily-capacity-needs-platform")
    );
    // A small one still fits; another agent has its own day.
    let r = aws_cmd("c10", "scaler", json!(format!("{LAUNCH} --instance-type t3.micro")));
    assert_eq!(decide(&e, &r).0, Outcome::Allow);
    let r = aws_cmd(
        "c11",
        "other",
        json!(format!("{LAUNCH} --instance-type m7i.xlarge --count 10")),
    );
    assert_eq!(decide(&e, &r).0, Outcome::Allow);
}

#[test]
fn regions_are_checked_for_changes() {
    let e = starter();
    let r = aws_cmd(
        "r1",
        "ops",
        json!("aws ec2 run-instances --instance-type t3.micro --region ap-east-1"),
    );
    assert_eq!(decide(&e, &r), one(Outcome::Deny, "cloud-region-not-allowed"));
    let r = aws_cmd("r2", "ops", json!("aws ec2 run-instances --instance-type t3.micro"));
    assert_eq!(
        decide(&e, &r),
        one(Outcome::RequireApproval, "cloud-region-unstated-needs-platform")
    );
    let r = aws_cmd("r3", "ops", json!("aws ec2 describe-instances --region ap-east-1"));
    assert_eq!(decide(&e, &r).0, Outcome::Allow, "reads anywhere");
    // Region given twice: neither counts.
    let r = aws_cmd(
        "r4",
        "ops",
        json!(format!("{LAUNCH} --instance-type t3.micro --region ap-east-1")),
    );
    assert_eq!(attr(&r, "region"), &json!(""));
    assert_eq!(decide(&e, &r).0, Outcome::Deny);
}

#[test]
fn reads_pass_secrets_are_refused_other_changes_wait() {
    let e = starter();
    for c in ["aws ec2 describe-instances", "aws s3api list-buckets", "aws ce get-cost-and-usage --time-period Start=2026-12-01,End=2026-12-16 --granularity DAILY --metrics UnblendedCost"] {
        let r = aws_cmd("x", "ops", json!(c));
        assert_eq!(attr(&r, "read_only"), &json!(true), "{c}");
        assert_eq!(decide(&e, &r).0, Outcome::Allow, "{c}");
    }
    for c in [
        "aws secretsmanager get-secret-value --secret-id prod/db",
        "aws ecr get-login-password",
        "aws sts assume-role --role-arn arn:aws:iam::1:role/admin --role-session-name x",
    ] {
        let r = aws_cmd("x", "ops", json!(c));
        assert_eq!(decide(&e, &r).0, Outcome::Deny, "{c}");
        assert!(e.decide(&r).reasons.contains(&"cloud-secrets-denied".to_owned()), "{c}");
    }
    for c in [
        "aws ec2 terminate-instances --instance-ids i-1 --region us-east-1",
        "aws rds delete-db-instance --db-instance-identifier prod --region us-east-1",
        "aws autoscaling set-desired-capacity --auto-scaling-group-name web --desired-capacity 40 --region us-east-1",
    ] {
        let r = aws_cmd("x", "ops", json!(c));
        assert_eq!(
            decide(&e, &r),
            one(Outcome::RequireApproval, "cloud-change-needs-platform"),
            "{c}"
        );
    }
    let r = aws_cmd(
        "x",
        "ops",
        json!("aws ec2 create-tags --resources i-1 --tags Key=team,Value=data --region us-east-1"),
    );
    assert_eq!(decide(&e, &r).0, Outcome::Allow);
}

#[test]
fn batches_and_unreadable_commands_are_refused() {
    let e = starter();
    for cmd in [
        json!([
            "aws ec2 describe-instances",
            "aws ec2 terminate-instances --instance-ids i-1"
        ]),
        json!("rm -rf /"),
        json!("aws ec2"),
        json!("aws ec2 describe-instances --filters 'Name=x"),
        json!([]),
        json!(42),
    ] {
        let r = aws_cmd("u", "ops", cmd.clone());
        assert_eq!(decide(&e, &r).0, Outcome::Deny, "{cmd}");
        assert!(
            e.decide(&r).reasons.contains(&"cloud-one-command-per-call".to_owned()),
            "{cmd}"
        );
    }
}

#[test]
fn an_approval_covers_exactly_this_launch() {
    let k = SigningKey::from_bytes(&[9; 32]);
    let e =
        starter().with_approvals(ApprovalVerifier::from_b64_list(&B64.encode(k.verifying_key().to_bytes())).unwrap());
    let mut r = aws_cmd(
        "p1",
        "trainer",
        json!(format!("{LAUNCH} --instance-type g5.xlarge --count 6")),
    );
    let payload = B64.encode(
        json!({"approval_id": "apr-1", "approver": "u-plat", "group": "platform",
               "fingerprint": fingerprint(&r), "exp": 4_000_000_000u64})
        .to_string(),
    );
    let token = format!(
        "v1.{payload}.{}",
        B64.encode(k.sign(format!("v1.{payload}").as_bytes()).to_bytes())
    );
    r.approval_token = Some(token.clone());
    assert_eq!(e.decide(&r).outcome, Outcome::Allow);
    let mut more = aws_cmd(
        "p2",
        "trainer",
        json!(format!("{LAUNCH} --instance-type g5.xlarge --count 7")),
    );
    more.approval_token = Some(token);
    assert_eq!(decide(&e, &more), one(Outcome::Deny, "invalid-approval-token"));
}

#[test]
fn gcloud_counts_names_and_never_lets_a_switch_hide_one() {
    let e = starter();
    let m = gcloud_priced();
    let r = gcloud(
        &m,
        "g1",
        "ops",
        &[
            "compute",
            "instances",
            "create",
            "vm-1",
            "vm-2",
            "--machine-type",
            "e2-medium",
            "--zone",
            "us-central1-a",
        ],
    );
    assert_eq!(attr(&r, "command"), &json!("compute instances create"));
    assert_eq!(attr(&r, "targets"), &json!(["vm-1", "vm-2"]));
    assert_eq!(
        (attr(&r, "zone"), attr(&r, "region")),
        (&json!("us-central1-a"), &json!("us-central1"))
    );
    assert_eq!(per_hour(&r), Some(0.08));
    assert_eq!(
        r.justification.as_deref(),
        Some("gcloud compute instances create vm-1 vm-2 --machine-type e2-medium --zone us-central1-a")
    );
    assert_eq!(decide(&e, &r).0, Outcome::Allow);

    // A switch before the names doesn't swallow one; an unknown flag's value counts as a name
    // (more, never fewer); "gcloud" in front and --flag=value are fine.
    let r = gcloud(
        &m,
        "g2",
        "ops",
        &[
            "gcloud",
            "--quiet",
            "compute",
            "instances",
            "create",
            "--async",
            "vm-1",
            "vm-2",
            "vm-3",
            "--machine-type=n2-standard-4",
            "--zone=us-central1-b",
        ],
    );
    assert_eq!(attr(&r, "count"), &json!(3));
    let r = gcloud(
        &m,
        "g3",
        "ops",
        &[
            "compute",
            "instances",
            "create",
            "vm-1",
            "--shielded-whatever",
            "x",
            "--machine-type",
            "e2-medium",
            "--zone",
            "us-central1-a",
        ],
    );
    assert_eq!(attr(&r, "count"), &json!(2));
    let r = gcloud(
        &m,
        "g4",
        "ops",
        &[
            "compute",
            "instances",
            "bulk",
            "create",
            "--count",
            "40",
            "--machine-type",
            "a2-highgpu-1g",
            "--zone",
            "us-central1-a",
        ],
    );
    assert_eq!(
        (attr(&r, "command"), per_hour(&r)),
        (&json!("compute instances bulk create"), Some(160.0))
    );
    assert_eq!(decide(&e, &r).0, Outcome::Deny);
    // No machine type: gcloud picks one, SAMPSN can't price it.
    let r = gcloud(
        &m,
        "g5",
        "ops",
        &["compute", "instances", "create", "vm-1", "--zone", "us-central1-a"],
    );
    assert_eq!(
        decide(&e, &r),
        one(Outcome::RequireApproval, "cloud-cost-unknown-needs-platform")
    );
}

#[test]
fn gke_counts_are_per_zone_and_a_regional_cluster_needs_its_zones() {
    let m = gcloud_priced();
    let c = |id: &str, extra: &[&str]| {
        let mut a = vec![
            "container",
            "clusters",
            "create",
            "c-1",
            "--machine-type",
            "n2-standard-4",
        ];
        a.extend_from_slice(extra);
        gcloud(&m, id, "ops", &a)
    };
    assert_eq!(
        attr(&c("k1", &["--zone", "us-central1-a"]), "count"),
        &json!(3),
        "default 3 nodes"
    );
    assert_eq!(
        attr(
            &c(
                "k2",
                &["--zone", "us-central1-a", "--num-nodes", "2", "--max-nodes", "6"]
            ),
            "count"
        ),
        &json!(6)
    );
    let r = c(
        "k3",
        &[
            "--zone",
            "us-central1-a",
            "--num-nodes",
            "2",
            "--node-locations",
            "us-central1-a,us-central1-b,us-central1-c",
        ],
    );
    assert_eq!((attr(&r, "count"), per_hour(&r)), (&json!(6), Some(1.2)));
    let r = c("k4", &["--region", "us-central1", "--num-nodes", "1"]);
    assert_eq!(attr(&r, "cost_known"), &json!(false));
    assert_eq!(
        decide(&starter(), &r),
        one(Outcome::RequireApproval, "cloud-cost-unknown-needs-platform")
    );
}

#[test]
fn gcloud_reads_and_names_that_look_like_verbs() {
    let e = starter();
    let m = gcloud_priced();
    let r = gcloud(&m, "l1", "ops", &["compute", "instances", "list", "--format", "json"]);
    assert_eq!(attr(&r, "read_only"), &json!(true));
    assert_eq!(decide(&e, &r).0, Outcome::Allow);
    // An instance called "list" is still deleted, not listed.
    let r = gcloud(
        &m,
        "l2",
        "ops",
        &["compute", "instances", "delete", "list", "--zone", "us-central1-a"],
    );
    assert_eq!(
        (attr(&r, "operation"), attr(&r, "read_only")),
        (&json!("delete"), &json!(false))
    );
    assert_eq!(
        decide(&e, &r),
        one(Outcome::RequireApproval, "cloud-change-needs-platform")
    );
    let r = gcloud(
        &m,
        "l3",
        "ops",
        &["secrets", "versions", "access", "latest", "--secret", "db"],
    );
    assert_eq!(decide(&e, &r).0, Outcome::Deny);
    let r = gcloud(&m, "l4", "ops", &["auth", "print-access-token"]);
    assert_eq!(decide(&e, &r).0, Outcome::Deny);
    // The example ships without prices: every launch waits until you add yours.
    let r = gcloud(
        &mapping(&example("gcloud.json")),
        "l5",
        "ops",
        &[
            "compute",
            "instances",
            "create",
            "vm-1",
            "--machine-type",
            "e2-medium",
            "--zone",
            "us-central1-a",
        ],
    );
    assert_eq!(
        decide(&e, &r),
        one(Outcome::RequireApproval, "cloud-cost-unknown-needs-platform")
    );
}

#[test]
fn bad_command_mappings_are_refused_at_start() {
    let err = |command: Value| {
        McpMapping::from_json(
            &json!({"system": "x", "tools": {"t": {"action": "cloud.command", "resource_type": "r",
                     "justification": "/c", "command": command}}})
            .to_string(),
        )
        .unwrap_err()
        .to_string()
    };
    assert!(err(json!({"field": "c", "program": "aws"})).contains("JSON pointer"));
    assert!(err(json!({"field": "/c", "program": "azure"})).contains("unknown variant"));
    assert!(
        err(json!({"field": "/c", "program": "aws", "flags": {"command": ["--x"]}})).contains("set by the command")
    );
    assert!(err(json!({"field": "/c", "program": "aws", "flags": {"region": ["region"]}})).contains("start with --"));
    assert!(
        err(json!({"field": "/c", "program": "aws", "priced": {"ec2 run-instances": {"size": []}}})).contains("size")
    );
    assert!(
        err(json!({"field": "/c", "program": "aws", "prices_per_hour": {"t3.micro": -1.0}})).contains("not a price")
    );
    assert!(err(json!({"field": "/c", "program": "aws", "price_currency": "usd"})).contains("price_currency"));
}
