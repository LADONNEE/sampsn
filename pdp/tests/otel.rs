//! OTLP export end to end: run the real binary against a fake collector and check what arrives.

use axum::{body::Bytes, extract::State, routing::post, Router};
use std::{
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

#[tokio::test]
async fn decisions_are_exported_as_spans_and_metrics() {
    let seen: Seen = Arc::default();
    let collector =
        Router::new()
            .route(
                "/v1/{signal}",
                post(
                    |State(seen): State<Seen>,
                     axum::extract::Path(signal): axum::extract::Path<String>,
                     body: Bytes| async move {
                        seen.lock().unwrap().push((signal, body.to_vec()));
                        ""
                    },
                ),
            )
            .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let otlp = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, collector).await.unwrap() });

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let (http, grpc) = (free_port(), free_port());
    let _pdp = Kill(
        Command::new(env!("CARGO_BIN_EXE_pdp"))
            .env("PDP_POLICY_DIR", root.join("policies/starter"))
            .env("PDP_HTTP_ADDR", format!("127.0.0.1:{http}"))
            .env("PDP_GRPC_ADDR", format!("127.0.0.1:{grpc}"))
            .env("OTEL_EXPORTER_OTLP_ENDPOINT", format!("http://{otlp}"))
            .env("OTEL_SERVICE_NAME", "af-test")
            .env("OTEL_BSP_SCHEDULE_DELAY", "100")
            .env("OTEL_METRIC_EXPORT_INTERVAL", "300")
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{http}/v0/decide");
    let body = std::fs::read_to_string(root.join("spec/examples/credit-release.request.json")).unwrap();
    let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let mut ok = false;
    for _ in 0..50 {
        let r = client
            .post(&url)
            .header("content-type", "application/json")
            .header("traceparent", format!("00-{trace_id}-00f067aa0ba902b7-01"))
            .body(body.clone())
            .send()
            .await;
        if let Ok(r) = r {
            assert!(r.status().is_success());
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "engine did not start");

    let trace_bytes: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&trace_id[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let mut found = (false, false);
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let s = seen.lock().unwrap();
        found.0 = s.iter().any(|(sig, b)| {
            sig == "traces"
                && contains(b, b"action_firewall.decide")
                && contains(b, &trace_bytes)
                && contains(b, b"require_approval")
                && contains(b, b"af-test")
        });
        found.1 = s.iter().any(|(sig, b)| {
            sig == "metrics"
                && contains(b, b"action_firewall.decisions")
                && contains(b, b"action_firewall.decision.duration")
        });
        if found.0 && found.1 {
            break;
        }
    }
    assert!(found.0, "no decision span joined to the caller's trace");
    assert!(found.1, "no decision metrics");
    // Privacy: the justification text never leaves in telemetry.
    let s = seen.lock().unwrap();
    let justification = serde_json::from_str::<serde_json::Value>(&body).unwrap()["justification"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!s.iter().any(|(_, b)| contains(b, justification.as_bytes())));
    // Nor does the person the agent acts for.
    assert!(!s.iter().any(|(_, b)| contains(b, b"u-1007")));
}
