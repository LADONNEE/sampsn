//! Access and IAM: identity servers' tool calls (examples/access/) and the starter pack
//! (policies/starter/access.cedar: self-service group "dev-readonly", admin group
//! "Administrators", own domain example.com).

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use pdp::{
    approval::{fingerprint, ApprovalVerifier},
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

fn mapping(name: &str) -> McpMapping {
    McpMapping::from_json(&std::fs::read_to_string(root().join("examples/access").join(name)).unwrap()).unwrap()
}

fn call_as(m: &McpMapping, id: &str, agent: &str, user: Option<&str>, tool: &str, args: Value) -> ActionRequest {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": tool, "arguments": args}});
    let mut headers = HashMap::from([("x-agent-id".to_owned(), agent.to_owned())]);
    if let Some(u) = user {
        headers.insert("x-on-behalf-of".into(), u.into());
    }
    match m.map(body.to_string().as_bytes(), &headers, id) {
        Mapped::Action(r) => *r,
        other => panic!("not an action: {other:?}"),
    }
}

fn call(m: &McpMapping, id: &str, tool: &str, args: Value) -> ActionRequest {
    call_as(m, id, "it-helper", Some("u-ann"), tool, args)
}

fn decide(e: &Engine, r: &ActionRequest) -> (Outcome, Vec<String>) {
    let d = e.decide(r);
    (d.outcome, d.reasons)
}

fn one(o: Outcome, rule: &str) -> (Outcome, Vec<String>) {
    (o, vec![rule.to_owned()])
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn engine_trusting(k: &SigningKey) -> Engine {
    let v = ApprovalVerifier::from_b64_list(&B64.encode(k.verifying_key().to_bytes())).unwrap();
    starter().with_approvals(v)
}

fn approve(k: &SigningKey, r: &mut ActionRequest, group: &str) {
    let payload = B64.encode(
        json!({"approval_id": "apr-1", "approver": "u-sec", "group": group,
               "fingerprint": fingerprint(r), "exp": 4_000_000_000u64})
        .to_string(),
    );
    let sig = k.sign(format!("v1.{payload}").as_bytes());
    r.approval_token = Some(format!("v1.{payload}.{}", B64.encode(sig.to_bytes())));
}

fn mapping_err(tools: Value) -> String {
    McpMapping::from_json(&json!({"system": "x", "tools": tools}).to_string())
        .unwrap_err()
        .to_string()
}

#[test]
fn every_example_mapping_loads_and_every_write_has_a_reason() {
    for (file, tools) in [("aws-iam.json", 29), ("okta.json", 28), ("entra-lokka.json", 2)] {
        let m = mapping(file);
        assert_eq!(m.tools.len(), tools, "{file}");
        for (name, t) in &m.tools {
            assert!(
                t.verb == "read" || t.justification.is_some(),
                "{file} {name}: a write without a justification is always refused"
            );
        }
    }
}

#[test]
fn templates_describe_the_change_and_a_missing_value_leaves_no_reason() {
    let m = mapping("aws-iam.json");
    let r = call(
        &m,
        "t1",
        "add_user_to_group",
        json!({"user_name": "ann", "group_name": "dev-readonly"}),
    );
    assert_eq!(
        r.justification.as_deref(),
        Some("add IAM user ann to group dev-readonly")
    );
    assert_eq!(
        (r.action.name.as_str(), r.resource.kind.as_str()),
        ("access.grant", "iam_user")
    );
    assert_eq!(r.attributes["grantee"], json!("ann"));
    assert_eq!(r.attributes["entitlement"], json!("dev-readonly"));

    // Missing or blank: no half-filled reason, so writes-need-reason refuses it.
    for args in [
        json!({"user_name": "ann"}),
        json!({"user_name": " ", "group_name": "dev-readonly"}),
    ] {
        let r = call(&m, "t2", "add_user_to_group", args);
        assert_eq!(r.justification, None);
        assert_eq!(decide(&starter(), &r), one(Outcome::Deny, "writes-need-reason"));
    }
    // Numbers are filled in; other punctuation stays as written.
    let m = McpMapping::from_json(
        &json!({"system": "x", "tools": {"t": {"action": "a.b", "resource_type": "r",
                 "justification": "{/n}: set {/a/b} (was {/c})"}}})
        .to_string(),
    )
    .unwrap();
    let r = call(&m, "t3", "t", json!({"n": 3, "a": {"b": "on"}, "c": "off"}));
    assert_eq!(r.justification.as_deref(), Some("3: set on (was off)"));
}

#[test]
fn bad_templates_are_refused_at_start() {
    let t = |j: &str| json!({"t": {"action": "a.b", "resource_type": "r", "justification": j}});
    assert!(
        mapping_err(t("always fine")).contains("at least one"),
        "a fixed text is no reason"
    );
    assert!(mapping_err(t("add {user}")).contains("not a JSON pointer"));
    assert!(mapping_err(t("add {/user")).contains("without '}'"));
    assert!(mapping_err(t("add /user}")).contains("without '{'"));
    assert!(mapping_err(t("add {/a{/b}}")).contains("not a JSON pointer"));
}

#[test]
fn self_service_groups_are_granted_and_others_wait_for_security() {
    let e = starter();
    let m = mapping("aws-iam.json");
    let grant = |id: &str, user: &str, group: &str| {
        call(
            &m,
            id,
            "add_user_to_group",
            json!({"user_name": user, "group_name": group}),
        )
    };
    assert_eq!(decide(&e, &grant("g1", "bob", "dev-readonly")).0, Outcome::Allow);
    assert_eq!(
        decide(&e, &grant("g2", "bob", "billing")),
        one(Outcome::RequireApproval, "access-grant-needs-security")
    );
    // Policies: only the listed ones; the admin ones never, approval or not.
    let attach = |id: &str, arn: &str| {
        call(
            &m,
            id,
            "attach_user_policy",
            json!({"user_name": "bob", "policy_arn": arn}),
        )
    };
    assert_eq!(
        decide(&e, &attach("g3", "arn:aws:iam::aws:policy/ReadOnlyAccess")),
        one(Outcome::RequireApproval, "access-grant-needs-security")
    );
    let (o, r) = decide(&e, &attach("g4", "arn:aws:iam::aws:policy/AdministratorAccess"));
    assert_eq!(o, Outcome::Deny);
    assert!(r.contains(&"access-admin-denied".to_owned()), "{r:?}");
    let k = key();
    let mut admin = grant("g5", "bob", "Administrators");
    approve(&k, &mut admin, "security");
    assert_eq!(engine_trusting(&k).decide(&admin).outcome, Outcome::Deny);
    let g = call(
        &m,
        "g6",
        "attach_group_policy",
        json!({"group_name": "ops", "policy_arn": "arn:aws:iam::aws:policy/IAMFullAccess"}),
    );
    assert_eq!(decide(&e, &g).0, Outcome::Deny);
}

#[test]
fn an_agent_does_not_grant_access_to_itself_or_its_user() {
    let e = starter();
    let m = mapping("okta.json");
    let grant = |id: &str, agent: &str, user: Option<&str>, grantee: &str| {
        call_as(
            &m,
            id,
            agent,
            user,
            "add_user_to_group",
            json!({"user_id": grantee, "group_id": "dev-readonly"}),
        )
    };
    assert_eq!(
        decide(&e, &grant("s1", "it-helper", Some("u-ann"), "u-bob")).0,
        Outcome::Allow
    );
    assert_eq!(
        decide(&e, &grant("s2", "it-helper", Some("u-ann"), "u-ann")),
        one(Outcome::RequireApproval, "access-grant-to-requester-needs-security")
    );
    assert_eq!(
        decide(&e, &grant("s3", "it-helper", None, "it-helper")),
        one(Outcome::RequireApproval, "access-grant-to-requester-needs-security")
    );
}

#[test]
fn an_approval_covers_exactly_this_grantee_and_entitlement() {
    let k = key();
    let e = engine_trusting(&k);
    let m = mapping("okta.json");
    let grant = |id: &str, user: &str, group: &str| {
        call(&m, id, "add_user_to_group", json!({"user_id": user, "group_id": group}))
    };
    let mut r = grant("a1", "u-bob", "00g-finance");
    assert_eq!(e.decide(&r).outcome, Outcome::RequireApproval);
    approve(&k, &mut r, "security");
    assert_eq!(e.decide(&r).outcome, Outcome::Allow);
    // The same token on another user or another group is no approval.
    for mut other in [grant("a2", "u-eve", "00g-finance"), grant("a3", "u-bob", "00g-payroll")] {
        other.approval_token = r.approval_token.clone();
        assert_eq!(decide(&e, &other), one(Outcome::Deny, "invalid-approval-token"));
    }
    // An approval from another group doesn't count.
    let mut r = grant("a4", "u-bob", "00g-finance");
    approve(&k, &mut r, "comms");
    assert_eq!(e.decide(&r).outcome, Outcome::RequireApproval);
}

#[test]
fn policy_documents_wait_for_security_and_the_approval_covers_the_document() {
    let k = key();
    let e = engine_trusting(&k);
    let m = mapping("aws-iam.json");
    let put = |id: &str, action: &str| {
        call(
            &m,
            id,
            "put_role_policy",
            json!({
            "role_name": "etl", "policy_name": "s3",
            "policy_document": {"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": action, "Resource": "arn:aws:s3:::reports/*"}]}}),
        )
    };
    let mut r = put("p1", "s3:GetObject");
    assert_eq!(
        decide(&e, &r),
        one(Outcome::RequireApproval, "access-policy-needs-security")
    );
    approve(&k, &mut r, "security");
    assert_eq!(e.decide(&r).outcome, Outcome::Allow);
    let mut wider = put("p2", "s3:*");
    wider.approval_token = r.approval_token.clone();
    assert_eq!(
        decide(&e, &wider),
        one(Outcome::Deny, "invalid-approval-token"),
        "a changed document needs a new approval"
    );

    let role = call(
        &m,
        "p3",
        "create_role",
        json!({"role_name": "etl",
        "assume_role_policy_document": "{\"Statement\":[]}"}),
    );
    assert_eq!(
        decide(&e, &role),
        one(Outcome::RequireApproval, "access-policy-needs-security")
    );
}

#[test]
fn keys_deletes_exports_and_apps_wait_for_security() {
    let e = starter();
    let aws = mapping("aws-iam.json");
    let okta = mapping("okta.json");
    for (r, rule) in [
        (
            call(&aws, "k1", "create_access_key", json!({"user_name": "bob"})),
            "credential-create-needs-security",
        ),
        (
            call(&aws, "k2", "delete_user", json!({"user_name": "bob", "force": true})),
            "identity-delete-needs-security",
        ),
        (
            call(&okta, "k3", "deactivate_user", json!({"user_id": "00u1"})),
            "identity-delete-needs-security",
        ),
        (
            call(&okta, "k4", "delete_group", json!({"group_id": "00g1"})),
            "identity-delete-needs-security",
        ),
        (
            call(&okta, "k5", "export_users_csv", json!({"output_path": "/tmp/u.csv"})),
            "identity-export-needs-security",
        ),
        (
            call(
                &okta,
                "k6",
                "install_oin_app",
                json!({"name": "box", "label": "Box", "sign_on_mode": "SAML_2_0"}),
            ),
            "app-change-needs-security",
        ),
        (
            call(&okta, "k7", "deactivate_application", json!({"app_id": "0oa1"})),
            "app-change-needs-security",
        ),
        (
            call(
                &okta,
                "k8",
                "update_group",
                json!({"group_id": "00g1", "profile": {"name": "x"}}),
            ),
            "identity-update-needs-security",
        ),
    ] {
        assert_eq!(
            decide(&e, &r),
            one(Outcome::RequireApproval, rule),
            "{}",
            r.action.tool.as_deref().unwrap()
        );
    }
    // Without a path, the export has no reason: refused, not queued.
    let r = call(&okta, "k9", "export_users_csv", json!({}));
    assert_eq!(decide(&e, &r), one(Outcome::Deny, "writes-need-reason"));
}

#[test]
fn accounts_with_outside_addresses_wait_for_security() {
    let e = starter();
    let m = mapping("okta.json");
    let create = |id: &str, email: &str| {
        call(
            &m,
            id,
            "create_user",
            json!({"profile": {"login": email, "email": email,
              "firstName": "A", "lastName": "B"}, "activate": true}),
        )
    };
    assert_eq!(decide(&e, &create("u1", "new.hire@example.com")).0, Outcome::Allow);
    for email in [
        "x@gmail.com",
        "x@example.com.evil.io",
        "x@mail.example.com",
        "x@examp1e.com",
    ] {
        assert_eq!(
            decide(&e, &create(&format!("u-{email}"), email)),
            one(Outcome::RequireApproval, "identity-outside-email-needs-security"),
            "{email}"
        );
    }
    // A changed email is how an account is taken over (password resets go there).
    let (o, mut r) = decide(
        &e,
        &call(
            &m,
            "u2",
            "update_user",
            json!({"user_id": "00u1", "profile": {"email": "x@gmail.com"}}),
        ),
    );
    assert_eq!(o, Outcome::RequireApproval);
    r.sort();
    assert_eq!(
        r,
        vec![
            "identity-outside-email-needs-security",
            "identity-update-needs-security"
        ]
    );
    // AWS users have no email; a new one has no rights until something is granted.
    let r = call(
        &mapping("aws-iam.json"),
        "u3",
        "create_user",
        json!({"user_name": "svc-report"}),
    );
    assert_eq!(decide(&e, &r).0, Outcome::Allow);
}

#[test]
fn bursts_of_grants_revokes_and_new_accounts_stop() {
    let e = starter();
    let m = mapping("okta.json");
    let grant = |i: usize| {
        call_as(
            &m,
            &format!("b{i}"),
            "onboarder@v1",
            None,
            "add_user_to_group",
            json!({"user_id": format!("00u{i}"), "group_id": "dev-readonly"}),
        )
    };
    for i in 0..20 {
        assert_eq!(decide(&e, &grant(i)).0, Outcome::Allow, "grant {i}");
    }
    assert_eq!(decide(&e, &grant(20)), one(Outcome::Deny, "access-grants-per-hour"));

    let revoke = |i: usize| {
        call_as(
            &m,
            &format!("r{i}"),
            "offboarder",
            None,
            "remove_user_from_group",
            json!({"user_id": format!("00u{i}"), "group_id": "00g-sales"}),
        )
    };
    for i in 0..50 {
        assert_eq!(decide(&e, &revoke(i)).0, Outcome::Allow, "revoke {i}");
    }
    assert_eq!(decide(&e, &revoke(50)), one(Outcome::Deny, "access-revokes-per-hour"));

    let aws = mapping("aws-iam.json");
    let create = |i: usize| {
        call_as(
            &aws,
            &format!("c{i}"),
            "provisioner",
            None,
            "create_user",
            json!({"user_name": format!("svc-{i}")}),
        )
    };
    for i in 0..20 {
        assert_eq!(decide(&e, &create(i)).0, Outcome::Allow, "create {i}");
    }
    assert_eq!(decide(&e, &create(20)), one(Outcome::Deny, "identity-creates-per-day"));
}

#[test]
fn graph_reads_pass_writes_wait_and_privileged_paths_are_refused() {
    let k = key();
    let e = engine_trusting(&k);
    let m = mapping("entra-lokka.json");
    let graph = |id: &str, method: &str, path: &str, body: Value| {
        call(
            &m,
            id,
            "Lokka-Microsoft",
            json!({"apiType": "graph", "method": method, "path": path, "body": body}),
        )
    };
    let r = graph("m1", "get", "/users", json!(null));
    assert_eq!(r.justification.as_deref(), Some("get /users"));
    assert_eq!(decide(&e, &r).0, Outcome::Allow);

    let add = |id: &str, member: &str| {
        graph(
            id,
            "post",
            "/groups/g-1/members/$ref",
            json!({"@odata.id": format!("https://graph.microsoft.com/v1.0/directoryObjects/{member}")}),
        )
    };
    let mut r = add("m2", "u-bob");
    assert_eq!(
        decide(&e, &r),
        one(Outcome::RequireApproval, "graph-write-needs-security")
    );
    approve(&k, &mut r, "security");
    assert_eq!(e.decide(&r).outcome, Outcome::Allow);
    let mut other = add("m3", "u-eve");
    other.approval_token = r.approval_token.clone();
    assert_eq!(
        decide(&e, &other),
        one(Outcome::Deny, "invalid-approval-token"),
        "the approval covers the body"
    );

    for path in [
        "/roleManagement/directory/roleAssignments",
        "/directoryRoles/r-1/members/$ref",
        "/servicePrincipals/sp-1/appRoleAssignedTo",
        "/users/u-1/appRoleAssignments",
        "/oauth2PermissionGrants",
        "/applications/a-1/owners/$ref",
        "/users/u-1/authentication/phoneMethods",
        "/applications/a-1/addPassword",
        "/subscriptions/s-1/providers/Microsoft.Authorization/roleAssignments/x",
    ] {
        let mut r = graph(&format!("m-{path}"), "post", path, json!({}));
        approve(&k, &mut r, "security");
        let (o, why) = decide(&e, &r);
        assert_eq!(o, Outcome::Deny, "{path}");
        assert!(why.contains(&"graph-privileged-denied".to_owned()), "{path}: {why:?}");
    }
    // Reading them is fine; other capitals still need an approval, like every write.
    assert_eq!(
        decide(&e, &graph("m4", "get", "/directoryRoles", json!(null))).0,
        Outcome::Allow
    );
    assert_eq!(
        decide(&e, &graph("m5", "post", "/DirectoryRoles/r-1/members/$ref", json!({}))),
        one(Outcome::RequireApproval, "graph-write-needs-security")
    );
    // Lokka's token and permission tools are not mapped, so they are refused.
    let r = call(
        &m,
        "m6",
        "add-graph-permission",
        json!({"scopes": ["Directory.ReadWrite.All"]}),
    );
    assert_eq!(decide(&e, &r).0, Outcome::Deny);
}

#[test]
fn reads_need_no_reason() {
    let e = starter();
    for (file, tool, args) in [
        ("aws-iam.json", "list_users", json!({})),
        (
            "aws-iam.json",
            "simulate_principal_policy",
            json!({"policy_source_arn": "arn:aws:iam::1:user/x", "action_names": ["s3:GetObject"]}),
        ),
        ("okta.json", "list_group_users", json!({"group_id": "00g1"})),
    ] {
        let r = call(&mapping(file), "r", tool, args);
        assert_eq!(decide(&e, &r).0, Outcome::Allow, "{tool}");
    }
}
