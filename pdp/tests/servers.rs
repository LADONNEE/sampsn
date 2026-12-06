use axum::body::Body;
use envoy_types::{
    ext_authz::v3::pb::{Authorization, CheckRequest},
    pb::envoy::service::auth::v3::{attribute_context, AttributeContext},
};
use http_body_util::BodyExt;
use pdp::{extauthz::ExtAuthz, http, Engine, McpMapping};
use std::{collections::HashMap, sync::Arc};
use tower::ServiceExt;

fn root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn parts() -> (Arc<Engine>, Arc<McpMapping>) {
    let e = Engine::from_dir(root().join("policies/starter")).unwrap();
    let m = McpMapping::from_json(&std::fs::read_to_string(root().join("examples/agentgateway/mapping.json")).unwrap())
        .unwrap();
    (Arc::new(e), Arc::new(m))
}

const BIG_RELEASE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"release_credit_block","arguments":{"sales_order":"4500012345","amount":184000,"currency":"EUR","reason":"paid"}}}"#;
const SMALL_RELEASE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"release_credit_block","arguments":{"sales_order":"4500012345","amount":1200,"currency":"EUR","reason":"paid"}}}"#;

fn check(method: &str, body: &str) -> CheckRequest {
    let headers: HashMap<String, String> = [("x-agent-id".to_owned(), "o2c-assistant".to_owned())]
        .into_iter()
        .collect();
    let mut http = attribute_context::HttpRequest::default();
    http.id = "env-1".into();
    http.method = method.into();
    http.headers = headers;
    http.body = body.into();
    let mut request = attribute_context::Request::default();
    request.http = Some(http);
    let mut attrs = AttributeContext::default();
    attrs.request = Some(request);
    let mut c = CheckRequest::default();
    c.attributes = Some(attrs);
    c
}

async fn grpc(method: &str, body: &str) -> (i32, String) {
    let (engine, mapping) = parts();
    let svc = ExtAuthz {
        engine,
        mapping,
        audit: None,
        identity: None,
        redeemer: None,
        mode: Default::default(),
    };
    let r = svc
        .check(tonic::Request::new(check(method, body)))
        .await
        .unwrap()
        .into_inner();
    let code = r.status.unwrap().code;
    let body = match r.http_response {
        Some(envoy_types::ext_authz::v3::pb::HttpResponse::DeniedResponse(d)) => d.body,
        _ => String::new(),
    };
    (code, body)
}

#[tokio::test]
async fn extauthz_allows_small_release() {
    assert_eq!(grpc("POST", SMALL_RELEASE).await.0, 0);
}

#[tokio::test]
async fn extauthz_blocks_big_release_with_approval_body() {
    let (code, body) = grpc("POST", BIG_RELEASE).await;
    assert_eq!(code, tonic::Code::PermissionDenied as i32);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["outcome"], "require_approval");
    assert_eq!(v["approval"]["approver_group"], "credit-management");
    assert_eq!(v["request_id"], "env-1");
}

#[tokio::test]
async fn extauthz_fails_closed_without_body_and_passes_get() {
    assert_eq!(grpc("POST", "").await.0, tonic::Code::PermissionDenied as i32);
    assert_eq!(grpc("GET", "").await.0, 0);
}

#[tokio::test]
async fn http_decide_and_mcp_check() {
    let (engine, mapping) = parts();
    let app = http::router(http::AppState {
        engine,
        mapping,
        audit: None,
        extra_health: None,
        identity: None,
        redeemer: None,
        mode: Default::default(),
    });

    let req = std::fs::read_to_string(root().join("spec/examples/credit-release.request.json")).unwrap();
    let res = app
        .clone()
        .oneshot(
            axum::http::Request::post("/v0/decide")
                .header("content-type", "application/json")
                .body(Body::from(req))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let v: serde_json::Value = serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(v["outcome"], "require_approval");

    let res = app
        .oneshot(
            axum::http::Request::post("/v0/mcp/check")
                .header("x-agent-id", "o2c-assistant")
                .body(Body::from(SMALL_RELEASE))
                .unwrap(),
        )
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(v["decision"]["outcome"], "allow");
}
