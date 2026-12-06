//! In-process latency of the decision path.
//! `cargo run --release -p action-firewall-pdp --example latency`
//!
//! Measures (1) Engine::decide on the spec example and (2) MCP body mapping + decide,
//! which is the work done per ext_authz call excluding the network hop.

use pdp::{mapping::Mapped, model::ActionRequest, Engine, McpMapping};
use std::{collections::HashMap, hint::black_box, time::Instant};

const N: usize = 200_000;

fn report(name: &str, mut ns: Vec<u64>) {
    ns.sort_unstable();
    let p = |q: f64| ns[((ns.len() as f64 * q) as usize).min(ns.len() - 1)] as f64 / 1000.0;
    println!(
        "{name:<28} p50 {:>6.1} us   p99 {:>6.1} us   p99.9 {:>6.1} us",
        p(0.50),
        p(0.99),
        p(0.999)
    );
}

fn main() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let engine = Engine::from_dir(root.join("policies/starter")).unwrap();
    let mapping =
        McpMapping::from_json(&std::fs::read_to_string(root.join("examples/agentgateway/mapping.json")).unwrap())
            .unwrap();
    let req: ActionRequest =
        serde_json::from_str(&std::fs::read_to_string(root.join("spec/examples/credit-release.request.json")).unwrap())
            .unwrap();
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"release_credit_block","arguments":{"sales_order":"4500012345","amount":184000,"currency":"EUR","reason":"paid","company_code":"1000"}}}"#;
    let headers: HashMap<String, String> = [
        ("x-agent-id".to_owned(), "o2c-assistant".to_owned()),
        ("x-on-behalf-of".to_owned(), "u-1007".to_owned()),
    ]
    .into_iter()
    .collect();

    for _ in 0..10_000 {
        black_box(engine.decide(&req));
    }

    let mut a = Vec::with_capacity(N);
    for _ in 0..N {
        let t = Instant::now();
        black_box(engine.decide(black_box(&req)));
        a.push(t.elapsed().as_nanos() as u64);
    }
    let mut b = Vec::with_capacity(N);
    for _ in 0..N {
        let t = Instant::now();
        if let Mapped::Action(r) = mapping.map(black_box(body), &headers, "bench") {
            black_box(engine.decide(&r));
        }
        b.push(t.elapsed().as_nanos() as u64);
    }
    println!("{} policies, {N} iterations each, single thread", engine.policy_count());
    report("decide (ActionRequest)", a);
    report("map MCP body + decide", b);
}
