//! Tool pinning: refuse calls to an MCP tool whose definition changed since a person reviewed it.
//!
//! An MCP server can change a tool after you approved it: a new description that tells the agent
//! to do something else, a wider input schema, or a new price in `_meta`. The gateway only sees
//! the agent's requests, never the server's `tools/list` answer, so the engine fetches the list
//! itself from the upstream server, every `check_every_secs`, and compares each tool with the
//! hash pinned in the mapping file:
//!
//! ```json
//! { "system": "plymove",
//!   "upstream": { "url": "https://mcp.example.com/mcp", "token_env": "UPSTREAM_MCP_TOKEN" },
//!   "pins": { "explain_position": "sha256:3f0c..." } }
//! ```
//!
//! Policies see `context.tool_pin` for calls to that system:
//!
//! | value        | meaning                                                              |
//! |--------------|----------------------------------------------------------------------|
//! | `ok`         | the tool is exactly what was pinned                                  |
//! | `changed`    | it differs: description, schema, annotations or `_meta` (price)      |
//! | `removed`    | pinned, but the server no longer lists it                            |
//! | `unpinned`   | the server lists it (or the agent calls it) but nobody pinned it     |
//! | `unverified` | no successful check within `max_age_secs`: the server's state is unknown |
//!
//! The starter rule `tool-pin-mismatch` denies anything but `ok` (fail closed). `pdp pins`
//! prints the current hashes to review and paste.
//!
//! The hash is SHA-256 over the tool object as JSON with keys sorted at every level and no
//! spaces, so key order and formatting never count as a change.

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::Duration,
};

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    /// The MCP server's Streamable HTTP endpoint, e.g. `https://mcp.example.com/mcp`.
    pub url: String,
    /// Name of the environment variable holding the token (never the token itself).
    #[serde(default)]
    pub token_env: Option<String>,
    /// Header the token goes in: `authorization` (sent as `Bearer <token>`) or e.g. `x-api-key`.
    #[serde(default = "default_token_header")]
    pub token_header: String,
    #[serde(default = "default_every")]
    pub check_every_secs: u64,
    /// Older than this without a successful check: every tool is `unverified`.
    #[serde(default = "default_max_age")]
    pub max_age_secs: u64,
}

fn default_token_header() -> String {
    "authorization".into()
}
fn default_every() -> u64 {
    300
}
fn default_max_age() -> u64 {
    900
}

/// Hash of one tool definition: `sha256:<hex>` over canonical JSON.
pub fn tool_hash(tool: &Value) -> String {
    let mut s = String::new();
    canonical(tool, &mut s);
    let d = Sha256::digest(s.as_bytes());
    format!("sha256:{}", d.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            let sorted: BTreeMap<_, _> = m.iter().collect();
            out.push('{');
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                canonical(v, out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, v) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(v, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

#[derive(Debug, Default)]
struct Live {
    /// When the last successful check finished.
    checked_ms: Option<u64>,
    tools: HashMap<String, String>,
    last_error: Option<String>,
}

/// Pinned hashes for one system and what its server lists now.
pub struct Pins {
    pub system: String,
    pub upstream: Upstream,
    expected: BTreeMap<String, String>,
    live: parking_lot::RwLock<Live>,
}

impl Pins {
    pub fn new(system: &str, upstream: Upstream, expected: BTreeMap<String, String>) -> Self {
        Self {
            system: system.to_owned(),
            upstream,
            expected,
            live: Default::default(),
        }
    }

    /// `context.tool_pin` for a call to `tool` at `now_ms`.
    pub fn status(&self, tool: &str, now_ms: u64) -> &'static str {
        let live = self.live.read();
        let fresh = live
            .checked_ms
            .is_some_and(|t| t + self.upstream.max_age_secs * 1000 >= now_ms);
        if !fresh {
            return "unverified";
        }
        match (self.expected.get(tool), live.tools.get(tool)) {
            (Some(want), Some(got)) if want == got => "ok",
            (Some(_), Some(_)) => "changed",
            (Some(_), None) => "removed",
            (None, _) => "unpinned",
        }
    }

    /// Record a successful `tools/list`. Logs every tool whose state changed.
    pub fn update(&self, tools: &[Value], now_ms: u64) {
        let fresh: HashMap<String, String> = tools
            .iter()
            .filter_map(|t| Some((t.get("name")?.as_str()?.to_owned(), tool_hash(t))))
            .collect();
        let mut live = self.live.write();
        for (name, want) in &self.expected {
            let was = live.tools.get(name);
            let now = fresh.get(name);
            if was != now && now != Some(want) {
                tracing::warn!(target: "pins", system = %self.system, tool = %name,
                    pinned = %want, now = now.map(String::as_str).unwrap_or("missing"),
                    "MCP tool differs from its pin: calls are refused until it is re-pinned");
            }
        }
        live.tools = fresh;
        live.checked_ms = Some(now_ms);
        live.last_error = None;
    }

    pub fn failed(&self, error: String) {
        tracing::warn!(target: "pins", system = %self.system, %error, "MCP tool list check failed");
        self.live.write().last_error = Some(error);
    }

    /// For `/healthz`.
    pub fn health(&self, now_ms: u64) -> Value {
        let live = self.live.read();
        let mut not_ok: Vec<Value> = self
            .expected
            .keys()
            .chain(live.tools.keys().filter(|k| !self.expected.contains_key(*k)))
            .filter_map(|t| {
                let s = self.status(t, now_ms);
                (s != "ok").then(|| json!({"tool": t, "status": s}))
            })
            .collect();
        not_ok.sort_by(|a, b| a["tool"].as_str().cmp(&b["tool"].as_str()));
        json!({
            "system": self.system,
            "checked_ms": live.checked_ms,
            "pinned": self.expected.len(),
            "not_ok": not_ok,
            "last_error": live.last_error,
        })
    }

    /// Check now, then every `check_every_secs`, until the process ends.
    pub fn spawn(self: &Arc<Self>) {
        let pins = self.clone();
        tokio::spawn(async move {
            let client = match http_client() {
                Ok(c) => c,
                Err(e) => return pins.failed(format!("{e:#}")),
            };
            let mut every = tokio::time::interval(Duration::from_secs(pins.upstream.check_every_secs.max(5)));
            loop {
                every.tick().await;
                match list_tools(&client, &pins.upstream).await {
                    Ok(tools) => pins.update(&tools, crate::totals::now_ms()),
                    Err(e) => pins.failed(format!("{e:#}")),
                }
            }
        });
    }
}

pub fn http_client() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

/// `tools/list` from an MCP server over Streamable HTTP (all pages).
pub async fn list_tools(client: &reqwest::Client, up: &Upstream) -> anyhow::Result<Vec<Value>> {
    let token = match &up.token_env {
        Some(name) => Some(std::env::var(name).map_err(|_| anyhow::anyhow!("{name} is not set"))?),
        None => None,
    };
    let mut session: Option<String> = None;
    let mut next_id = 0u64;
    let mut call = |method: &str, params: Value, notify: bool| {
        let body = if notify {
            json!({"jsonrpc": "2.0", "method": method, "params": params})
        } else {
            next_id += 1;
            json!({"jsonrpc": "2.0", "id": next_id, "method": method, "params": params})
        };
        let mut rq = client
            .post(&up.url)
            .header("accept", "application/json, text/event-stream")
            .json(&body);
        if let Some(t) = &token {
            rq = if up.token_header.eq_ignore_ascii_case("authorization") {
                rq.bearer_auth(t)
            } else {
                rq.header(up.token_header.as_str(), t)
            };
        }
        (rq, if notify { None } else { Some(next_id) })
    };

    let (rq, id) = call(
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "action-firewall-pins", "version": env!("CARGO_PKG_VERSION")}}),
        false,
    );
    let resp = rq.send().await?;
    session = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or(session);
    let init = read_result(resp, id).await?;
    let version = init["protocolVersion"].as_str().unwrap_or("2025-06-18").to_owned();
    let with_session = |rq: reqwest::RequestBuilder| {
        let rq = rq.header("mcp-protocol-version", version.as_str());
        match &session {
            Some(s) => rq.header("mcp-session-id", s.as_str()),
            None => rq,
        }
    };
    let (rq, _) = call("notifications/initialized", json!({}), true);
    let r = with_session(rq).send().await?;
    anyhow::ensure!(
        r.status().is_success(),
        "notifications/initialized: HTTP {}",
        r.status()
    );

    let mut tools = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..100 {
        let params = match &cursor {
            Some(c) => json!({"cursor": c}),
            None => json!({}),
        };
        let (rq, id) = call("tools/list", params, false);
        let page = read_result(with_session(rq).send().await?, id).await?;
        if let Some(list) = page["tools"].as_array() {
            tools.extend(list.iter().cloned());
        }
        cursor = page["nextCursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    anyhow::ensure!(cursor.is_none(), "tools/list: more than 100 pages");
    if let Some(s) = &session {
        // End the session politely; failures here do not matter.
        let _ = client.delete(&up.url).header("mcp-session-id", s.as_str()).send().await;
    }
    Ok(tools)
}

/// The JSON-RPC `result` for `id`, from a JSON or an SSE (`text/event-stream`) response.
async fn read_result(resp: reqwest::Response, id: Option<u64>) -> anyhow::Result<Value> {
    let status = resp.status();
    let sse = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|c| c.starts_with("text/event-stream"));
    let text = resp.text().await?;
    anyhow::ensure!(
        status.is_success(),
        "HTTP {status}: {}",
        text.chars().take(200).collect::<String>()
    );
    let messages: Vec<Value> = if sse {
        sse_data(&text).filter_map(|d| serde_json::from_str(&d).ok()).collect()
    } else {
        vec![serde_json::from_str(&text)?]
    };
    let msg = messages
        .into_iter()
        .find(|m| id.is_none_or(|id| m["id"] == json!(id)))
        .ok_or_else(|| anyhow::anyhow!("no JSON-RPC response with id {id:?}"))?;
    if let Some(e) = msg.get("error") {
        anyhow::bail!("JSON-RPC error: {e}");
    }
    Ok(msg["result"].clone())
}

/// The `data` of each event: consecutive `data:` lines joined by newlines.
fn sse_data(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split("\n\n").filter_map(|event| {
        let lines: Vec<&str> = event
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(|l| l.strip_prefix(' ').unwrap_or(l))
            .collect();
        (!lines.is_empty()).then(|| lines.join("\n"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_ignores_key_order_and_spacing() {
        let a: Value = serde_json::from_str(r#"{"name":"t","inputSchema":{"type":"object","properties":{}}}"#).unwrap();
        let b: Value =
            serde_json::from_str(r#"{ "inputSchema": { "properties": {}, "type": "object" }, "name": "t" }"#).unwrap();
        assert_eq!(tool_hash(&a), tool_hash(&b));
        let c: Value = serde_json::from_str(r#"{"name":"t","inputSchema":{"type":"object"}}"#).unwrap();
        assert_ne!(tool_hash(&a), tool_hash(&c));
    }

    #[test]
    fn sse_events_are_parsed() {
        let t = "event: message\ndata: {\"id\":1}\n\nid: 2\ndata: {\"a\":\ndata: 2}\n\n";
        let got: Vec<_> = sse_data(t).collect();
        assert_eq!(got, vec!["{\"id\":1}", "{\"a\":\n2}"]);
    }
}
