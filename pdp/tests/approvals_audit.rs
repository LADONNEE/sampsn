use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use pdp::{
    approval::{fingerprint, ApprovalVerifier},
    audit::{self, AuditLog},
    model::{ActionRequest, Outcome},
    Engine,
};
use serde_json::json;

fn root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn example() -> ActionRequest {
    serde_json::from_str(&std::fs::read_to_string(root().join("spec/examples/credit-release.request.json")).unwrap())
        .unwrap()
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn engine_trusting(k: &SigningKey) -> Engine {
    let v = ApprovalVerifier::from_b64_list(&B64.encode(k.verifying_key().to_bytes())).unwrap();
    Engine::from_dir(root().join("policies/starter"))
        .unwrap()
        .with_approvals(v)
}

fn token(k: &SigningKey, approver: &str, group: &str, fp: &str, exp: u64) -> String {
    let payload = B64.encode(
        json!({"approval_id":"apr-1","approver":approver,"group":group,"fingerprint":fp,"exp":exp}).to_string(),
    );
    let sig = k.sign(format!("v1.{payload}").as_bytes());
    format!("v1.{payload}.{}", B64.encode(sig.to_bytes()))
}

const FUTURE: u64 = 4_000_000_000;

#[test]
fn approval_for_this_exact_action_allows() {
    let k = key(1);
    let mut r = example();
    let first = engine_trusting(&k).decide(&r);
    assert_eq!(first.outcome, Outcome::RequireApproval);
    let fp = first.approval.unwrap().fingerprint.unwrap();
    assert_eq!(fp, fingerprint(&r));

    r.approval_token = Some(token(&k, "u-3001", "credit-management", &fp, FUTURE));
    let d = engine_trusting(&k).decide(&r);
    assert_eq!(d.outcome, Outcome::Allow, "{d:?}");
    assert_eq!(d.approved_by.unwrap().approver, "u-3001");
}

#[test]
fn approval_cannot_be_reused_for_more_money_or_another_order() {
    let k = key(1);
    let mut r = example();
    let fp = fingerprint(&r);
    r.approval_token = Some(token(&k, "u-3001", "credit-management", &fp, FUTURE));

    let mut bigger = r.clone();
    bigger.amount.as_mut().unwrap().value = 900_000.0;
    let d = engine_trusting(&k).decide(&bigger);
    assert_eq!(d.outcome, Outcome::Deny);
    assert_eq!(d.reasons, vec!["invalid-approval-token"]);

    let mut other = r.clone();
    other.resource.id = Some("4500099999".into());
    assert_eq!(engine_trusting(&k).decide(&other).outcome, Outcome::Deny);
}

#[test]
fn forged_expired_or_wrong_group_tokens_do_not_allow() {
    let (k, mallory) = (key(1), key(2));
    let mut r = example();
    let fp = fingerprint(&r);

    r.approval_token = Some(token(&mallory, "u-3001", "credit-management", &fp, FUTURE));
    assert_eq!(engine_trusting(&k).decide(&r).reasons, vec!["invalid-approval-token"]);

    r.approval_token = Some(token(&k, "u-3001", "credit-management", &fp, 1));
    assert_eq!(engine_trusting(&k).decide(&r).reasons, vec!["invalid-approval-token"]);

    // Valid signature, but approved by a group the policy does not accept: still needs approval.
    r.approval_token = Some(token(&k, "u-4001", "sales-management", &fp, FUTURE));
    assert_eq!(engine_trusting(&k).decide(&r).outcome, Outcome::RequireApproval);

    // Engine with no approval keys rejects any token.
    let plain = Engine::from_dir(root().join("policies/starter")).unwrap();
    assert_eq!(plain.decide(&r).outcome, Outcome::Deny);
}

#[test]
fn nobody_approves_their_own_request() {
    let k = key(1);
    let mut r = example();
    let me = r.actor.on_behalf_of.as_ref().unwrap().id.clone();
    r.approval_token = Some(token(&k, &me, "credit-management", &fingerprint(&r), FUTURE));
    let d = engine_trusting(&k).decide(&r);
    assert_eq!(d.outcome, Outcome::Deny);
    assert_eq!(d.reasons, vec!["four-eyes-no-self-approval"]);
}

#[test]
fn audit_chain_verifies_and_detects_tampering() {
    let dir = std::env::temp_dir().join(format!("af-audit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.jsonl");
    let _ = std::fs::remove_file(&path);
    let k = key(7);
    let pubkey = audit::public_key_b64(&k);

    let log = AuditLog::open(&path, Some(k.clone())).unwrap();
    for i in 0..3 {
        log.append("decision", json!({"request_id": format!("r{i}"), "outcome": "allow"}))
            .unwrap();
    }
    drop(log);
    // Reopening continues the same chain.
    AuditLog::open(&path, Some(k))
        .unwrap()
        .append("outcome", json!({"request_id":"r2","change_id":"CHG-1"}))
        .unwrap();
    assert_eq!(audit::verify_file(&path, Some(&pubkey)), Ok(4));

    let original = std::fs::read_to_string(&path).unwrap();

    let edited = original.replacen("\"outcome\":\"allow\"", "\"outcome\":\"deny\"", 1);
    std::fs::write(&path, edited).unwrap();
    assert!(audit::verify_file(&path, None)
        .unwrap_err()
        .contains("line 1: content was modified"));

    let lines: Vec<&str> = original.lines().collect();
    std::fs::write(&path, [lines[0], lines[2], lines[3]].join("\n")).unwrap();
    assert!(audit::verify_file(&path, None).unwrap_err().contains("line 2"));

    std::fs::write(&path, &original).unwrap();
    assert!(audit::verify_file(&path, Some(&audit::public_key_b64(&key(8))))
        .unwrap_err()
        .contains("signature"));
}

#[test]
fn approval_is_bound_to_attributes_too() {
    let k = key(1);
    let mut r = example();
    r.approval_token = Some(token(&k, "u-3001", "credit-management", &fingerprint(&r), FUTURE));
    r.attributes.insert("company_code".into(), json!("9999"));
    assert_eq!(engine_trusting(&k).decide(&r).reasons, vec!["invalid-approval-token"]);
}
