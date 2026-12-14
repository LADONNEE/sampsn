//! `pdp audit-verify` / `audit-report` over several logs (one per engine replica), and
//! `pdp audit-cat`, run as the real binary.

use pdp::audit::{self, AuditLog};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("af-audit-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn decision(id: &str, outcome: &str, shadow: bool, system: &str) -> Value {
    let mut body = json!({
        "request": {
            "request_id": id,
            "actor": { "agent": { "id": "o2c-assistant" } },
            "action": { "name": "sales_order.release_credit_block" },
            "resource": { "system": system },
            "amount": { "value": 184000.0, "currency": "EUR" }
        },
        "decision": { "request_id": id, "outcome": outcome, "reasons": ["credit-release-over-50k"] }
    });
    if shadow {
        body["mode"] = json!("shadow");
    }
    body
}

/// Two replica logs signed with the same key (as the Helm chart does); returns the public key.
fn two_replicas(d: &Path) -> String {
    let seed = audit::generate_seed().unwrap();
    let key = || audit::signing_key_from_b64(&seed).unwrap();
    let a = AuditLog::open(d.join("pdp-0.jsonl"), Some(key())).unwrap();
    a.append("decision", decision("req-a1", "require_approval", true, "sap-s4-prod"))
        .unwrap();
    a.append("decision", decision("req-a2", "allow", false, "sap-s4-prod"))
        .unwrap();
    let b = AuditLog::open(d.join("pdp-1.jsonl"), Some(key())).unwrap();
    b.append("decision", decision("req-b1", "deny", true, "salesforce"))
        .unwrap();
    audit::public_key_b64(&key())
}

fn pdp(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_pdp")).args(args).output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn verify_checks_every_replica_log_and_names_the_broken_one() {
    let d = dir("verify");
    let key = two_replicas(&d);
    let (a, b) = (d.join("pdp-0.jsonl"), d.join("pdp-1.jsonl"));
    let (a, b, ds) = (a.to_str().unwrap(), b.to_str().unwrap(), d.to_str().unwrap());

    // Files one by one, or the whole folder: one combined answer.
    let (code, out, _) = pdp(&["audit-verify", a, b, &key]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("OK: 2 logs, 3 records, chain and signatures intact"),
        "{out}"
    );
    let (code, out, _) = pdp(&["audit-verify", ds, &key]);
    assert_eq!(code, 0);
    assert!(out.contains("OK: 2 logs, 3 records"), "{out}");
    // The same file twice counts once; a single log keeps the old output.
    let (_, out, _) = pdp(&["audit-verify", a, a, &key]);
    assert_eq!(out.trim(), "OK: 2 records, chain and signatures intact");

    // Tamper with replica 1: the failure names it, replica 0 is still checked.
    let t = std::fs::read_to_string(b).unwrap().replace("\"deny\"", "\"allow\"");
    std::fs::write(b, t).unwrap();
    let (code, out, err) = pdp(&["audit-verify", ds, &key]);
    assert_eq!(code, 2);
    assert!(out.contains("pdp-0.jsonl: 2 records"), "{out}");
    assert!(err.contains("TAMPERED") && err.contains("pdp-1.jsonl"), "{err}");
    assert!(err.contains("1 of 2 logs failed verification"), "{err}");

    // A missing log is an error, not taken for a public key.
    let missing = d.join("pdp-9.jsonl");
    let (code, _, err) = pdp(&["audit-verify", missing.to_str().unwrap(), &key]);
    assert_ne!(code, 0);
    assert!(err.contains("no such file"), "{err}");
}

#[test]
fn report_adds_up_replicas_with_a_count_per_file() {
    let d = dir("report");
    two_replicas(&d);
    let (code, out, err) = pdp(&["audit-report", d.to_str().unwrap(), "--examples", "5"]);
    assert_eq!(code, 0, "{err}");
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["decisions"], 3);
    assert_eq!(r["enforced"]["allow"], 1);
    assert_eq!(r["shadow"]["require_approval"], 1);
    assert_eq!(r["shadow"]["deny"], 1);
    assert_eq!(r["would_block_by_system"]["sap-s4-prod"], 1);
    assert_eq!(r["would_block_by_system"]["salesforce"], 1);
    assert_eq!(r["examples"].as_array().unwrap().len(), 2);
    let files = r["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0]["decisions"], 2);
    assert_eq!(files[1]["decisions"], 1);

    // One file: same output as before (no `files`).
    let (_, out, _) = pdp(&["audit-report", d.join("pdp-1.jsonl").to_str().unwrap()]);
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["decisions"], 1);
    assert!(r.get("files").is_none());
}

#[test]
fn audit_cat_copies_a_log_byte_for_byte() {
    let d = dir("cat");
    let key = two_replicas(&d);
    let src = d.join("pdp-0.jsonl");
    let (code, out, _) = pdp(&["audit-cat", src.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert_eq!(out, std::fs::read_to_string(&src).unwrap());
    let copy = d.join("copied").join("pdp-0.jsonl");
    std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
    std::fs::write(&copy, out).unwrap();
    assert_eq!(audit::verify_file(&copy, Some(&key)).unwrap(), 2);
}
